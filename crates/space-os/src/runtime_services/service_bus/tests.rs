#![cfg(all(test, not(target_arch = "wasm32")))]

use std::sync::Arc;

use peer_fabric::{
    EphemeralMessage, EphemeralPayload, EphemeralTarget, FabricCeremonies, FabricDataPlane,
    FabricEvent, GrantableRole, SpaceId,
};
use serde_json::{Map, Value};

use super::domains_builtin::handle_domains_call;
use super::notifications_builtin::handle_notifications_hint_call;
use super::pubsub_builtin::handle_pubsub_call;
use super::stream_builtin::handle_stream_call;
use super::wire::*;
use super::*;
use crate::runtime_services::error::ClientErrorCode;
use crate::runtime_services::fs_watch::FsWatchRegistry;
use crate::runtime_services::instances::LaunchOrigin;
use crate::runtime_services::manifest::{
    CAP_FS_MOUNT, CAP_SRV_CONNECT, CONTRACT_SURFACE_WM, GrantedCapability, KernelContract,
};
use crate::runtime_services::model::{
    InboundHandleScopeKind, PermissionTargetInput, ServiceEndpointKind, ServiceFrameInput,
    ServiceHandleAttachmentInput, ServiceTargetInput,
};
use crate::runtime_services::process::ProcessManager;
use crate::runtime_services::streaming::StreamingSessionRegistry;
const PKG_WORKBENCH: &str = "sys.workbench";
use crate::fs::SpaceFsBackend;
use crate::runtime_services::process::TargetKind;
use crate::runtime_services::sys_tree::SysTree;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{DeviceRef, FabricNode, PeerCaps, ProtocolFlags, StorageClass};
use space_fs::{FsBackend, FsPath, FsWritePolicy, MemoryBackend};
use std::num::NonZeroU32;

const TEST_ICON_WEBP: &[u8] = &[
    82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0, 7,
    208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
];

async fn make_workbench_pm(facade: &Arc<dyn FabricDataPlane>) -> Arc<ProcessManager> {
    let sys_mem = Arc::new(MemoryBackend::new());
    sys_mem
        .mkdir(&FsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .mkdir(&FsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .write(
            &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
            serde_json::json!({
                "name": PKG_WORKBENCH,
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Workbench" },
                    "icon": "assets/icon.webp",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM],
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage workbench surfaces" } }
                    ]
                }
            })
            .to_string()
            .as_bytes(),
        )
        .await
        .expect("workbench manifest");
    sys_mem
        .mkdir(&FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir assets");
    sys_mem
        .write(
            &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("workbench icon");
    sys_mem
        .write(
            &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
            b"<html>workbench</html>",
        )
        .await
        .expect("workbench html");
    Arc::new(ProcessManager::with_sys_tree(
        Arc::clone(facade),
        Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
    ))
}

async fn install_test_app(
    pm: &ProcessManager,
    space_backend: &SpaceFsBackend,
    space: SpaceId,
    app_id: &str,
    contracts: &[KernelContract],
    mounts: &[(&str, &str)],
) {
    let root = FsPath::parse(&format!("/data/apps/{app_id}")).expect("p");
    space_backend
        .mkdir_with_policy(&root, FsWritePolicy::ManagersOnly)
        .await
        .expect("mkdir app");
    space_backend
        .mkdir_with_policy(
            &root.join_segment("assets").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir assets");
    space_backend
        .write(
            &FsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("write icon");
    let mut cap_specs: Vec<serde_json::Value> = contracts
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": CAP_SRV_CONNECT,
                "arguments": { "contracts": [c.as_str()] },
                "reason": { "en": "Test contract" }
            })
        })
        .collect();
    let mut approved_caps: Vec<String> = contracts
        .iter()
        .map(|c| GrantedCapability::kernel_srv(*c).to_key())
        .collect();
    for (path, mode) in mounts {
        cap_specs.push(serde_json::json!({
            "id": CAP_FS_MOUNT,
            "arguments": { "path": path, "mode": mode },
            "reason": { "en": "Test mount" }
        }));
        approved_caps.push(format!("fs:mount:{mode}:{path}"));
    }
    space_backend
        .write(
            &root.join_segment("package.json").expect("p"),
            serde_json::json!({
                "name": app_id,
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": app_id },
                    "icon": "assets/icon.webp",
                    "entry": "index.html",
                    "capabilities": cap_specs
                }
            })
            .to_string()
            .as_bytes(),
        )
        .await
        .expect("write manifest");
    space_backend
        .write(
            &root.join_segment("index.html").expect("p"),
            b"<html>app</html>",
        )
        .await
        .expect("write html");
    pm.install_from_source(
        Some(space),
        &format!("/data/apps/{app_id}"),
        approved_caps,
        vec![],
        1_000,
    )
    .await
    .expect("install app");
}

#[tokio::test]
async fn path_anchored_pubsub_enforces_capability_mounts_and_per_mount_generation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(9, 1_760_000_000_000));
    let user = UserIdentity::from_seed([9; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [99; 32]);
    let endpoint = EndpointId::from_bytes([9; 32]);
    let local = LocalNode::boot_from_store(
        device.clone(),
        hub.register_endpoint(endpoint),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([109; 32])),
        env as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local");
    local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        ))
        .await
        .expect("auth own device");
    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nonzero"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let _tasks = fabric.spawn_handlers();
    let facade: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;

    let space = SpaceId::from_bytes([0x55; 32]);
    let os = crate::SpaceOs::new(Arc::clone(&facade));
    let _space_handle = os
        .create_space(space.default_domain(), "/space", BTreeMap::new(), [9; 32])
        .await
        .expect("create space");

    let pm = make_workbench_pm(&facade).await;
    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceFsBackend::for_space(Arc::clone(&facade), space);
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir data");
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data/apps").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");
    space_backend
        .mkdir(&FsPath::parse("/data/docs").expect("p"))
        .await
        .expect("mkdir docs");
    space_backend
        .mkdir(&FsPath::parse("/data/extra").expect("p"))
        .await
        .expect("mkdir extra");
    space_backend
        .write(&FsPath::parse("/data/docs/note.md").expect("p"), b"hello")
        .await
        .expect("write note");
    space_backend
        .write(&FsPath::parse("/data/extra/doc.md").expect("p"), b"extra")
        .await
        .expect("write doc");
    let note_ref = space_backend
        .resolve_object_ref(&FsPath::parse("/data/docs/note.md").expect("p"))
        .await
        .expect("resolve note");
    let docs_ref = space_backend
        .resolve_object_ref(&FsPath::parse("/data/docs").expect("p"))
        .await
        .expect("resolve docs dir");

    install_test_app(
        &pm,
        &space_backend,
        space,
        "org.example.nopubsub",
        &[],
        &[("/data/docs", "ro")],
    )
    .await;
    install_test_app(
        &pm,
        &space_backend,
        space,
        "org.example.pubsub",
        &[KernelContract::Pubsub],
        &[("/data/docs", "ro"), ("/data/extra", "rw")],
    )
    .await;

    let workbench = pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("workbench");
    let no_pubsub_proc = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.nopubsub",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn nopubsub")
        .0
        .expect("launched");
    let pubsub_proc = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.pubsub",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn pubsub")
        .0
        .expect("launched");

    let bus = Arc::new(ServiceBusState::new());
    let denied_conn = bus
        .insert(facade.as_ref(), no_pubsub_proc.pid, ServiceKind::Pubsub)
        .expect("conn");
    let conn = bus
        .insert(facade.as_ref(), pubsub_proc.pid, ServiceKind::Pubsub)
        .expect("conn");

    let note_fs_path = format!("/spaces/{space_hex}/data/docs/note.md");
    let docs_fs_path = format!("/spaces/{space_hex}/data/docs");
    let extra_fs_path = format!("/spaces/{space_hex}/data/extra/doc.md");

    // 1. Process without `kernel.pubsub@1` is rejected on subscribe.
    let err = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &denied_conn,
        "subscribe",
        &serde_json::json!({ "path": note_fs_path, "channel": "collab" }).to_string(),
        None,
    )
    .await
    .expect_err("process without kernel.pubsub@1 must be rejected");
    assert_eq!(err.code, ClientErrorCode::PermissionDenied);

    // 2. Subscribe without `path` fails schema validation (no domain-wide wildcard pubsub).
    let err = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "subscribe",
        &serde_json::json!({ "channel": "collab" }).to_string(),
        None,
    )
    .await
    .expect_err("path-less subscribe must fail");
    assert_eq!(err.code, ClientErrorCode::InvalidInput);

    // 3. Publish in write mode on a read-only mount is rejected; read mode succeeds.
    let err = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "publish",
        &serde_json::json!({ "path": note_fs_path, "channel": "collab", "mode": "write" })
            .to_string(),
        Some(b"delta".to_vec()),
    )
    .await
    .expect_err("write publish on ro mount must fail");
    assert_eq!(err.code, ClientErrorCode::ReadOnly);

    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "publish",
        &serde_json::json!({ "path": note_fs_path, "channel": "collab", "mode": "read" })
            .to_string(),
        Some(b"cursor".to_vec()),
    )
    .await
    .expect("read publish on ro mount succeeds");

    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "publish",
        &serde_json::json!({ "path": extra_fs_path, "channel": "collab", "mode": "write" })
            .to_string(),
        Some(b"delta".to_vec()),
    )
    .await
    .expect("write publish on rw mount succeeds");

    // 4. Subscribe to file and directory paths; verify delivery and payload shape.
    let file_sub_resp = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "subscribe",
        &serde_json::json!({ "path": note_fs_path, "channel": "collab" }).to_string(),
        None,
    )
    .await
    .expect("subscribe file");
    let file_sub_val: Value = serde_json::from_str(&file_sub_resp.result_json).expect("json");
    let file_sub_id = file_sub_val["subId"].as_str().expect("subId").to_owned();

    let dir_sub_resp = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "subscribe",
        &serde_json::json!({ "path": docs_fs_path, "channel": "typing" }).to_string(),
        None,
    )
    .await
    .expect("subscribe dir");
    let dir_sub_val: Value = serde_json::from_str(&dir_sub_resp.result_json).expect("json");
    assert_eq!(dir_sub_val["path"], Value::String(docs_fs_path.clone()));

    let author = DeviceRef {
        user: user.user_id(),
        device: device.device_id(),
    };
    let edit_ev = FabricEvent::EphemeralReceived(EphemeralMessage {
        domain: space.default_domain(),
        channel: EphemeralChannel::new("collab").expect("channel"),
        target: EphemeralTarget::EditDelta {
            object: note_ref.object,
        },
        author,
        payload: EphemeralPayload::new(b"secret-delta".to_vec()).expect("payload"),
    });
    let dir_presence_ev = FabricEvent::EphemeralReceived(EphemeralMessage {
        domain: space.default_domain(),
        channel: EphemeralChannel::new("typing").expect("channel"),
        target: EphemeralTarget::Presence {
            object: Some(docs_ref.object),
        },
        author,
        payload: EphemeralPayload::new(b"typing".to_vec()).expect("payload"),
    });
    let domain_wide_ev = FabricEvent::EphemeralReceived(EphemeralMessage {
        domain: space.default_domain(),
        channel: EphemeralChannel::new("collab").expect("channel"),
        target: EphemeralTarget::Presence { object: None },
        author,
        payload: EphemeralPayload::new(b"wide".to_vec()).expect("payload"),
    });

    let delivered = bus.dispatch_fabric_event(&edit_ev, &pm);
    assert_eq!(delivered.len(), 1);
    assert_eq!(
        delivered[0].binary_payload.as_deref(),
        Some(b"secret-delta".as_slice())
    );
    let ev_json: Value = serde_json::from_str(&delivered[0].event_json).expect("json");
    assert_eq!(ev_json["kind"], "ephemeral");
    assert_eq!(ev_json["subId"], file_sub_id);
    assert_eq!(ev_json["path"], note_fs_path);
    assert_eq!(ev_json["mode"], "write");

    let dir_delivered = bus.dispatch_fabric_event(&dir_presence_ev, &pm);
    assert_eq!(dir_delivered.len(), 1);
    let dir_ev_json: Value = serde_json::from_str(&dir_delivered[0].event_json).expect("json");
    assert_eq!(dir_ev_json["mode"], "read");

    assert!(
        bus.dispatch_fabric_event(&domain_wide_ev, &pm).is_empty(),
        "path-anchored subscriptions must never receive object-less domain-wide events"
    );

    // 5. Same-node local pubsub loopback: a SECOND local connection subscribed to the same
    //    `(domain, object, channel)` receives locally published frames immediately, while the
    //    publisher connection does NOT receive its own echo.
    let conn_peer = bus
        .insert(facade.as_ref(), pubsub_proc.pid, ServiceKind::Pubsub)
        .expect("peer conn");
    let peer_sub_resp = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn_peer,
        "subscribe",
        &serde_json::json!({ "path": extra_fs_path, "channel": "collab" }).to_string(),
        None,
    )
    .await
    .expect("peer subscribe rw file");
    let peer_sub_id =
        serde_json::from_str::<Value>(&peer_sub_resp.result_json).expect("json")["subId"]
            .as_str()
            .expect("subId")
            .to_owned();
    let mut local_rx = bus.subscribe_local_events();
    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "publish",
        &serde_json::json!({ "path": extra_fs_path, "channel": "collab", "mode": "write" })
            .to_string(),
        Some(b"local-crdt-delta".to_vec()),
    )
    .await
    .expect("publish write loopback");
    let loopback_ev = local_rx
        .try_recv()
        .expect("peer local connection must receive loopback ephemeral event");
    assert_eq!(loopback_ev.connection_id, conn_peer.connection_id);
    assert_eq!(
        loopback_ev.binary_payload.as_deref(),
        Some(b"local-crdt-delta".as_slice())
    );
    let loopback_json: Value = serde_json::from_str(&loopback_ev.event_json).expect("json");
    assert_eq!(loopback_json["subId"], peer_sub_id);
    assert_eq!(loopback_json["mode"], "write");
    assert!(
        local_rx.try_recv().is_err(),
        "publisher connection must NOT receive its own loopback echo"
    );
    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn_peer,
        "unsubscribe",
        &serde_json::json!({ "subId": peer_sub_id }).to_string(),
        None,
    )
    .await
    .expect("peer unsubscribe");

    // 6. Revoking UNRELATED mount `/data/extra` keeps `/data/docs/note.md` alive WITHOUT pruning
    //    because each mount tracks its own monotonic MountGeneration!
    pm.permissions_revoke_self(
        pubsub_proc.pid,
        &PermissionTargetInput::Capability {
            key: "fs:mount:rw:/data/extra".to_owned(),
        },
    )
    .await
    .expect("revoke unrelated mount");
    assert_eq!(
        bus.dispatch_fabric_event(&edit_ev, &pm).len(),
        1,
        "revoking an unrelated mount must not invalidate active per-mount subscriptions"
    );

    // 6. Unsubscribe by subId halts delivery for that subscription only.
    let unsub_resp = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "unsubscribe",
        &serde_json::json!({ "subId": file_sub_id }).to_string(),
        None,
    )
    .await
    .expect("unsubscribe");
    let unsub_val: Value = serde_json::from_str(&unsub_resp.result_json).expect("json");
    assert_eq!(unsub_val["unsubscribed"], Value::Bool(true));
    assert!(bus.dispatch_fabric_event(&edit_ev, &pm).is_empty());

    // 7. Revoking `/data/docs` mount IMMEDIATELY halts the still-registered directory subscription!
    pm.permissions_revoke_self(
        pubsub_proc.pid,
        &PermissionTargetInput::Capability {
            key: "fs:mount:ro:/data/docs".to_owned(),
        },
    )
    .await
    .expect("revoke docs mount");
    assert!(
        bus.dispatch_fabric_event(&dir_presence_ev, &pm).is_empty(),
        "revoking target mount must immediately halt delivery"
    );
}

#[tokio::test]
async fn fs_watch_enforces_mounts_recursion_lazy_subtree_and_lagged_signals() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(19, 1_760_000_000_000));
    let user = UserIdentity::from_seed([19; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [119; 32]);
    let endpoint = EndpointId::from_bytes([19; 32]);
    let local = LocalNode::boot_from_store(
        device.clone(),
        hub.register_endpoint(endpoint),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([129; 32])),
        env as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local");
    local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        ))
        .await
        .expect("auth own device");
    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nonzero"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let _tasks = fabric.spawn_handlers();
    let facade: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;

    let space = SpaceId::from_bytes([0x66; 32]);
    let os = crate::SpaceOs::new(Arc::clone(&facade));
    let _space_handle = os
        .create_space(space.default_domain(), "/space", BTreeMap::new(), [19; 32])
        .await
        .expect("create space");

    let pm = make_workbench_pm(&facade).await;
    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceFsBackend::for_space(Arc::clone(&facade), space);
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir data");
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data/apps").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");
    space_backend
        .mkdir(&FsPath::parse("/data/docs").expect("p"))
        .await
        .expect("mkdir docs");
    space_backend
        .mkdir(&FsPath::parse("/data/docs/sub").expect("p"))
        .await
        .expect("mkdir sub");
    space_backend
        .mkdir(&FsPath::parse("/data/secret").expect("p"))
        .await
        .expect("mkdir secret");
    space_backend
        .write(&FsPath::parse("/data/docs/note.md").expect("p"), b"v1")
        .await
        .expect("write note");
    space_backend
        .write(&FsPath::parse("/data/docs/sub/deep.md").expect("p"), b"d1")
        .await
        .expect("write deep");
    space_backend
        .write(&FsPath::parse("/data/secret/top.md").expect("p"), b"s1")
        .await
        .expect("write secret");

    install_test_app(
        &pm,
        &space_backend,
        space,
        "org.example.watcher",
        &[],
        &[("/data/docs", "ro")],
    )
    .await;
    let workbench = pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("workbench");
    let watcher_proc = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.watcher",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn watcher")
        .0
        .expect("launched");

    let watches = FsWatchRegistry::new();
    let mut watch_rx = watches.subscribe_backend_events();
    let drain_events = |rx: &mut tokio::sync::broadcast::Receiver<
        crate::runtime_services::model::FsWatchEvent,
    >| {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    };
    let watcher_ref = pm.process(watcher_proc.pid).expect("watcher proc");

    // 1. Watching an unmounted path is denied.
    let err = watches
        .register_watch(
            &facade,
            &watcher_ref,
            &FsPath::parse(&format!("/spaces/{space_hex}/data/secret/top.md")).expect("p"),
            false,
        )
        .await
        .expect_err("unmounted path must be denied");
    assert_eq!(err.code, ClientErrorCode::NotFound);

    // 2. Register file watch, shallow dir watch, recursive dir watch, and lazy non-existent subtree watch.
    let file_watch = watches
        .register_watch(
            &facade,
            &watcher_ref,
            &FsPath::parse(&format!("/spaces/{space_hex}/data/docs/note.md")).expect("p"),
            false,
        )
        .await
        .expect("file watch");
    let shallow_watch = watches
        .register_watch(
            &facade,
            &watcher_ref,
            &FsPath::parse(&format!("/spaces/{space_hex}/data/docs")).expect("p"),
            false,
        )
        .await
        .expect("shallow dir watch");
    let recursive_watch = watches
        .register_watch(
            &facade,
            &watcher_ref,
            &FsPath::parse(&format!("/spaces/{space_hex}/data/docs")).expect("p"),
            true,
        )
        .await
        .expect("recursive dir watch");
    let lazy_watch = watches
        .register_watch(
            &facade,
            &watcher_ref,
            &FsPath::parse(&format!("/spaces/{space_hex}/data/docs/future")).expect("p"),
            true,
        )
        .await
        .expect("lazy subtree watch");

    let note_ref = space_backend
        .resolve_object_ref(&FsPath::parse("/data/docs/note.md").expect("p"))
        .await
        .expect("note ref");
    let deep_ref = space_backend
        .resolve_object_ref(&FsPath::parse("/data/docs/sub/deep.md").expect("p"))
        .await
        .expect("deep ref");
    let secret_ref = space_backend
        .resolve_object_ref(&FsPath::parse("/data/secret/top.md").expect("p"))
        .await
        .expect("secret ref");

    // Secret object triggers ZERO watches.
    pm.dispatch_fabric_event(&FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: secret_ref.object,
        record_id: peer_fabric::RecordId::from_bytes([0x11; 32]),
    })
    .await;
    assert!(drain_events(&mut watch_rx).is_empty());

    // Direct child file triggers file + shallow + recursive watches, NOT lazy watch.
    pm.dispatch_fabric_event(&FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: note_ref.object,
        record_id: peer_fabric::RecordId::from_bytes([0x12; 32]),
    })
    .await;
    let note_hits = drain_events(&mut watch_rx);
    let note_ids: BTreeSet<String> = note_hits.iter().map(|e| e.watch_id.clone()).collect();
    assert!(note_ids.contains(&file_watch.watch_id));
    assert!(note_ids.contains(&shallow_watch.watch_id));
    assert!(note_ids.contains(&recursive_watch.watch_id));
    assert!(!note_ids.contains(&lazy_watch.watch_id));

    // Nested grandchild triggers ONLY recursive watch (NOT file or shallow dir watch!).
    pm.dispatch_fabric_event(&FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: deep_ref.object,
        record_id: peer_fabric::RecordId::from_bytes([0x13; 32]),
    })
    .await;
    let deep_hits = drain_events(&mut watch_rx);
    let deep_ids: BTreeSet<String> = deep_hits.iter().map(|e| e.watch_id.clone()).collect();
    assert_eq!(deep_ids.len(), 1);
    assert!(deep_ids.contains(&recursive_watch.watch_id));

    // Creating `/data/docs/future/new.txt` upgrades the lazy watch on next event!
    space_backend
        .mkdir(&FsPath::parse("/data/docs/future").expect("p"))
        .await
        .expect("mkdir future");
    space_backend
        .write(
            &FsPath::parse("/data/docs/future/new.txt").expect("p"),
            b"ok",
        )
        .await
        .expect("write future file");
    let future_file_ref = space_backend
        .resolve_object_ref(&FsPath::parse("/data/docs/future/new.txt").expect("p"))
        .await
        .expect("future ref");
    pm.dispatch_fabric_event(&FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: future_file_ref.object,
        record_id: peer_fabric::RecordId::from_bytes([0x14; 32]),
    })
    .await;
    let future_hits = drain_events(&mut watch_rx);
    let future_ids: BTreeSet<String> = future_hits.iter().map(|e| e.watch_id.clone()).collect();
    assert!(
        future_ids.contains(&lazy_watch.watch_id),
        "lazy subtree watch must upgrade once target directory appears"
    );

    // Unprivileged `/data/docs` watch must NEVER wake on DomainControlUpdated.
    pm.dispatch_fabric_event(&FabricEvent::DomainControlUpdated {
        domain: space.default_domain(),
        head: peer_fabric::DomainControlId::from_bytes([0x21; 32]),
    })
    .await;
    assert!(
        drain_events(&mut watch_rx).is_empty(),
        "unprivileged subpath watch must not receive DomainControlUpdated"
    );

    // Deleting `/data/docs/note.md` fires file_watch AND downgrades it so re-creation fires again!
    space_backend
        .remove(&FsPath::parse("/data/docs/note.md").expect("p"))
        .await
        .expect("remove note.md");
    pm.dispatch_fabric_event(&FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: peer_fabric::ObjectId::from_bytes([0xee; 32]),
        record_id: peer_fabric::RecordId::from_bytes([0x16; 32]),
    })
    .await;
    let del_ids: BTreeSet<String> = drain_events(&mut watch_rx)
        .into_iter()
        .map(|e| e.watch_id)
        .collect();
    assert!(
        del_ids.contains(&file_watch.watch_id),
        "deleting watched file must fire and downgrade to pending watch"
    );
    space_backend
        .write(&FsPath::parse("/data/docs/note.md").expect("p"), b"reborn")
        .await
        .expect("recreate note.md");
    let reborn_ref = space_backend
        .resolve_object_ref(&FsPath::parse("/data/docs/note.md").expect("p"))
        .await
        .expect("reborn ref");
    pm.dispatch_fabric_event(&FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: reborn_ref.object,
        record_id: peer_fabric::RecordId::from_bytes([0x17; 32]),
    })
    .await;
    let reborn_ids: BTreeSet<String> = drain_events(&mut watch_rx)
        .into_iter()
        .map(|e| e.watch_id)
        .collect();
    assert!(
        reborn_ids.contains(&file_watch.watch_id),
        "recreating watched file must upgrade pending watch and fire"
    );

    // Honest lagged signal emits `lagged: true` for all valid watches.
    let lagged = watches.emit_lagged_for_all_valid(&pm);
    assert_eq!(lagged.len(), 4);
    assert!(lagged.iter().all(|e| e.lagged));

    // Unwatch removes one watch cleanly.
    assert!(
        watches
            .unwatch(watcher_proc.pid, &file_watch.watch_id)
            .expect("unwatch")
    );
    assert_eq!(watches.emit_lagged_for_all_valid(&pm).len(), 3);

    // Revoking mount immediately suppresses BOTH normal events and lagged signals.
    pm.permissions_revoke_self(
        watcher_proc.pid,
        &PermissionTargetInput::Capability {
            key: "fs:mount:ro:/data/docs".to_owned(),
        },
    )
    .await
    .expect("revoke mount");
    pm.dispatch_fabric_event(&FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: reborn_ref.object,
        record_id: peer_fabric::RecordId::from_bytes([0x15; 32]),
    })
    .await;
    assert!(drain_events(&mut watch_rx).is_empty());
    assert!(watches.emit_lagged_for_all_valid(&pm).is_empty());
}

#[tokio::test]
async fn kernel_stream_enforces_path_anchor_rbac_binary_transfer_and_revocation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(29, 1_760_000_000_000));

    let alice_user = UserIdentity::from_seed([29; 32]);
    let alice_dev = DeviceIdentity::from_seed(alice_user.user_id(), [129; 32]);
    let alice_ep = EndpointId::from_bytes([29; 32]);
    let alice_local = LocalNode::boot_from_store(
        alice_dev.clone(),
        hub.register_endpoint(alice_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([209; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot alice");
    alice_local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &alice_user,
            UserControlOp::AuthorizeDevice {
                device: alice_dev.device_id(),
                hpke_pubkey: alice_dev.hpke_public_key(),
            },
        ))
        .await
        .expect("auth alice");
    let alice_fabric = FabricNode::boot(
        Arc::clone(&alice_local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nonzero"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("alice fabric");
    let _alice_tasks = alice_fabric.spawn_handlers();
    let alice_facade: Arc<dyn FabricDataPlane> =
        Arc::clone(&alice_fabric) as Arc<dyn FabricDataPlane>;

    let bob_user = UserIdentity::from_seed([30; 32]);
    let bob_dev = DeviceIdentity::from_seed(bob_user.user_id(), [130; 32]);
    let bob_ep = EndpointId::from_bytes([30; 32]);
    let bob_local = LocalNode::boot_from_store(
        bob_dev.clone(),
        hub.register_endpoint(bob_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([210; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot bob");
    bob_local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &bob_user,
            UserControlOp::AuthorizeDevice {
                device: bob_dev.device_id(),
                hpke_pubkey: bob_dev.hpke_public_key(),
            },
        ))
        .await
        .expect("auth bob");
    let bob_fabric = FabricNode::boot(
        Arc::clone(&bob_local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nonzero"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("bob fabric");
    let _bob_tasks = bob_fabric.spawn_handlers();
    let bob_facade: Arc<dyn FabricDataPlane> = Arc::clone(&bob_fabric) as Arc<dyn FabricDataPlane>;

    // Establish a shared space where Bob is an Editor via real invitation claim + sync.
    let space = SpaceId::from_bytes([0x77; 32]);
    let domain = space.default_domain();
    let alice_os = crate::SpaceOs::new(Arc::clone(&alice_facade));
    let _space_handle = alice_os
        .create_space(domain, "/space", BTreeMap::new(), [29; 32])
        .await
        .expect("create space");
    let (_, invite_bundle) = alice_fabric
        .create_invitation(
            domain,
            Some(space),
            GrantableRole::Editor,
            peer_fabric::GrantAudience::Targeted(bob_user.user_id()),
            None,
            Some("StreamSpace".to_owned()),
        )
        .await
        .expect("create bob invite");
    bob_fabric
        .claim_invitation(invite_bundle)
        .await
        .expect("bob claim invite");
    bob_fabric
        .sync_with_peer(alice_ep, domain)
        .await
        .expect("bob sync");

    let alice_backend = SpaceFsBackend::for_space(Arc::clone(&alice_facade), space);
    alice_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir data");
    alice_backend
        .mkdir_with_policy(
            &FsPath::parse("/data/apps").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");
    alice_backend
        .mkdir(&FsPath::parse("/data/shared").expect("p"))
        .await
        .expect("mkdir shared");
    alice_backend
        .write(
            &FsPath::parse("/data/shared/canvas.bin").expect("p"),
            b"canvas-v1",
        )
        .await
        .expect("write canvas");
    alice_backend
        .mkdir_with_policy(
            &FsPath::parse("/data/admin").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir admin");
    alice_backend
        .write_with_policy(
            &FsPath::parse("/data/admin/policy.bin").expect("p"),
            b"admin-only",
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("write admin file");

    let alice_pm = make_workbench_pm(&alice_facade).await;
    let bob_pm = make_workbench_pm(&bob_facade).await;
    install_test_app(
        &alice_pm,
        &alice_backend,
        space,
        "org.example.streamer",
        &[KernelContract::Stream, KernelContract::Pubsub],
        &[("/data/shared", "rw"), ("/data/admin", "rw")],
    )
    .await;
    bob_fabric
        .sync_with_peer(alice_ep, domain)
        .await
        .expect("bob sync files & app");
    bob_pm
        .install_from_source(
            Some(space),
            "/data/apps/org.example.streamer",
            vec![
                GrantedCapability::kernel_srv(KernelContract::Stream).to_key(),
                GrantedCapability::kernel_srv(KernelContract::Pubsub).to_key(),
                "fs:mount:rw:/data/shared".to_owned(),
                "fs:mount:rw:/data/admin".to_owned(),
            ],
            vec![],
            1_000,
        )
        .await
        .expect("bob install app");

    let space_hex = hex::encode(space.as_bytes());
    let alice_wb = alice_pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("alice wb");
    let alice_proc = alice_pm
        .spawn_instance(
            alice_wb.pid,
            Some(&space_hex),
            "org.example.streamer",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("alice proc")
        .0
        .expect("launched");
    let bob_wb = bob_pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("bob wb");
    let bob_proc = bob_pm
        .spawn_instance(
            bob_wb.pid,
            Some(&space_hex),
            "org.example.streamer",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("bob proc")
        .0
        .expect("launched");

    let alice_bus = Arc::new(ServiceBusState::new());
    let bob_bus = Arc::new(ServiceBusState::new());
    let mut alice_events = alice_bus.subscribe_local_events();
    let mut bob_events = bob_bus.subscribe_local_events();

    let alice_conn = alice_bus
        .insert(alice_facade.as_ref(), alice_proc.pid, ServiceKind::Stream)
        .expect("alice stream conn");
    let bob_conn = bob_bus
        .insert(bob_facade.as_ref(), bob_proc.pid, ServiceKind::Stream)
        .expect("bob stream conn");
    let bob_pubsub_conn = bob_bus
        .insert(bob_facade.as_ref(), bob_proc.pid, ServiceKind::Pubsub)
        .expect("bob pubsub conn");

    let canvas_path = format!("/spaces/{space_hex}/data/shared/canvas.bin");
    let admin_path = format!("/spaces/{space_hex}/data/admin/policy.bin");

    // 1. Editor Bob has RW FS mount on `/data/admin`, but `policy.bin` is `ManagersOnly` ->
    //    BOTH `pubsub.publish(mode: "write")` and `stream.open(mode: "write")` MUST fail with PermissionDenied!
    let pubsub_err = handle_pubsub_call(
        bob_facade.as_ref(),
        &bob_pm,
        &bob_bus,
        &bob_pubsub_conn,
        "publish",
        &serde_json::json!({ "path": admin_path, "channel": "collab", "mode": "write" })
            .to_string(),
        Some(b"forged-edit".to_vec()),
    )
    .await
    .expect_err("non-manager Editor must not write-publish to ManagersOnly file");
    assert_eq!(pubsub_err.code, ClientErrorCode::PermissionDenied);
    assert!(
        pubsub_err.message.contains("object write policy"),
        "service-bus write policy guard must reject before hitting peer-fabric: {}",
        pubsub_err.message
    );

    let stream_err = handle_stream_call(
        bob_facade.as_ref(),
        &bob_pm,
        &bob_bus,
        &bob_conn,
        "open",
        &serde_json::json!({
            "peerEndpointHex": hex::encode(alice_ep.as_bytes()),
            "path": admin_path,
            "channel": "sync",
            "mode": "write"
        })
        .to_string(),
        None,
    )
    .await
    .expect_err("non-manager Editor must not open Write stream on ManagersOnly file");
    assert_eq!(stream_err.code, ClientErrorCode::PermissionDenied);
    assert!(
        stream_err.message.contains("object write policy"),
        "service-bus write policy guard must reject before dialing peer-fabric: {}",
        stream_err.message
    );

    // 2. Alice listens on `/data/shared/canvas.bin`; Bob opens a `write` stream and exchanges binary frames!
    let listen_resp = handle_stream_call(
        alice_facade.as_ref(),
        &alice_pm,
        &alice_bus,
        &alice_conn,
        "listen",
        &serde_json::json!({ "path": canvas_path, "channel": "sync" }).to_string(),
        None,
    )
    .await
    .expect("alice listen");
    let listen_val: Value = serde_json::from_str(&listen_resp.result_json).expect("json");
    let listener_id = listen_val["listenerId"]
        .as_str()
        .expect("listenerId")
        .to_owned();

    let open_resp = handle_stream_call(
        bob_facade.as_ref(),
        &bob_pm,
        &bob_bus,
        &bob_conn,
        "open",
        &serde_json::json!({
            "peerEndpointHex": hex::encode(alice_ep.as_bytes()),
            "path": canvas_path,
            "channel": "sync",
            "mode": "write"
        })
        .to_string(),
        None,
    )
    .await
    .expect("bob open stream");
    let open_val: Value = serde_json::from_str(&open_resp.result_json).expect("json");
    let bob_stream_id = open_val["streamId"].as_str().expect("streamId").to_owned();

    let incoming_ev = tokio::time::timeout(std::time::Duration::from_secs(3), alice_events.recv())
        .await
        .expect("timeout waiting for stream.incoming")
        .expect("alice event");
    let incoming_json: Value = serde_json::from_str(&incoming_ev.event_json).expect("json");
    assert_eq!(incoming_json["kind"], "stream.incoming");
    assert_eq!(incoming_json["listenerId"], listener_id);
    assert_eq!(incoming_json["mode"], "write");
    let alice_stream_id = incoming_json["streamId"]
        .as_str()
        .expect("alice streamId")
        .to_owned();

    // Bob sends binary frame -> Alice receives exact bytes -> Alice acks and replies -> Bob receives!
    handle_stream_call(
        bob_facade.as_ref(),
        &bob_pm,
        &bob_bus,
        &bob_conn,
        "send",
        &serde_json::json!({ "streamId": bob_stream_id }).to_string(),
        Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
    )
    .await
    .expect("bob send");

    let data_ev = tokio::time::timeout(std::time::Duration::from_secs(3), alice_events.recv())
        .await
        .expect("timeout waiting for alice data")
        .expect("alice data ev");
    let data_json: Value = serde_json::from_str(&data_ev.event_json).expect("json");
    assert_eq!(data_json["kind"], "stream.data");
    assert_eq!(data_json["streamId"], alice_stream_id);
    assert_eq!(
        data_ev.binary_payload.as_deref(),
        Some(&[0xDE, 0xAD, 0xBE, 0xEF][..])
    );

    handle_stream_call(
        alice_facade.as_ref(),
        &alice_pm,
        &alice_bus,
        &alice_conn,
        "ack",
        &serde_json::json!({ "streamId": alice_stream_id, "frames": 1 }).to_string(),
        None,
    )
    .await
    .expect("alice ack");

    handle_stream_call(
        alice_facade.as_ref(),
        &alice_pm,
        &alice_bus,
        &alice_conn,
        "send",
        &serde_json::json!({ "streamId": alice_stream_id }).to_string(),
        Some(b"pong-frame".to_vec()),
    )
    .await
    .expect("alice reply");

    let reply_ev = tokio::time::timeout(std::time::Duration::from_secs(3), bob_events.recv())
        .await
        .expect("timeout waiting for bob reply")
        .expect("bob reply ev");
    assert_eq!(
        reply_ev.binary_payload.as_deref(),
        Some(b"pong-frame".as_slice())
    );

    // 3. Revoking Bob's `/data/shared` mount + pruning tears down Bob's stream and notifies Alice.
    bob_pm
        .permissions_revoke_self(
            bob_proc.pid,
            &PermissionTargetInput::Capability {
                key: "fs:mount:rw:/data/shared".to_owned(),
            },
        )
        .await
        .expect("revoke bob mount");
    let dropped = bob_bus.prune_for_pid(bob_proc.pid, &bob_pm);
    assert_eq!(
        dropped.streams.len(),
        1,
        "revoked stream handle must be returned for teardown"
    );
    release_bus_resources(bob_facade.as_ref(), dropped).await;

    let closed_ev = tokio::time::timeout(std::time::Duration::from_secs(3), alice_events.recv())
        .await
        .expect("timeout waiting for stream.closed")
        .expect("alice closed ev");
    let closed_json: Value = serde_json::from_str(&closed_ev.event_json).expect("json");
    assert_eq!(closed_json["kind"], "stream.closed");
    assert_eq!(closed_json["streamId"], alice_stream_id);
}

#[tokio::test]
async fn domains_service_strict_tag_isolation_and_fail_fast_create_child() {
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
    };
    use peer_fabric::{FabricNode, PeerCaps, ProtocolFlags, StorageClass};
    use std::num::NonZeroU32;

    use crate::SpaceOs;
    use crate::runtime_services::manifest::{
        CAP_FS_MOUNT, CAP_SRV_CONNECT, CONTRACT_SURFACE_WM, GrantedCapability, KernelContract,
    };
    const PKG_WORKBENCH: &str = "sys.workbench";
    use crate::fs::SpaceFsBackend;
    use crate::runtime_services::process::TargetKind;
    use crate::runtime_services::sys_tree::SysTree;
    use space_fs::{FsBackend, FsWritePolicy, MemoryBackend};

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(92, 1_760_000_000_000));
    let user = UserIdentity::from_seed([92; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [192; 32]);
    let endpoint = EndpointId::from_bytes([92; 32]);
    let local = LocalNode::boot_from_store(
        device.clone(),
        hub.register_endpoint(endpoint),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([202; 32])),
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
    let _tasks = fabric.spawn_handlers();
    let facade: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
    let os = SpaceOs::new(Arc::clone(&facade));
    let space = SpaceId::from_bytes([0xD5; 32]);
    let bob = peer_fabric::UserId::from_bytes([0xBB; 32]);
    os.create_space(
        space.default_domain(),
        "/space",
        BTreeMap::from([(bob, GrantableRole::Editor)]),
        [92; 32],
    )
    .await
    .expect("create space");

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
    mem.write(
        &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
        TEST_ICON_WEBP,
    )
    .await
    .expect("icon");
    mem.write(
        &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
        serde_json::json!({
            "name": PKG_WORKBENCH,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Workbench" },
                "icon": "assets/icon.webp",
                "units": [{
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM],
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage workspace windows" } }
                    ]
                }]
            }
        })
        .to_string()
        .as_bytes(),
    )
    .await
    .expect("workbench pkg");
    mem.write(
        &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
        b"<html>workbench</html>",
    )
    .await
    .expect("workbench html");

    let pm = Arc::new(ProcessManager::with_sys_tree(
        Arc::clone(&facade),
        Arc::new(SysTree::new(mem, BTreeMap::new())),
    ));
    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceFsBackend::for_space(Arc::clone(&facade), space);
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir data");
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data/apps").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");

    async fn install_domain_app(
        backend: &SpaceFsBackend,
        pm: &ProcessManager,
        space: SpaceId,
        app_id: &str,
        contracts: &[KernelContract],
    ) {
        let root = FsPath::parse(&format!("/data/apps/{app_id}")).expect("p");
        backend
            .mkdir_with_policy(&root, FsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir app");
        backend
            .mkdir_with_policy(
                &root.join_segment("assets").expect("p"),
                FsWritePolicy::ManagersOnly,
            )
            .await
            .expect("mkdir assets");
        backend
            .write(
                &FsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("p"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("icon");
        let mut cap_objs: Vec<Value> = contracts
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": CAP_SRV_CONNECT,
                    "arguments": { "contracts": [c.as_str()] },
                    "reason": { "en": "Child domain access" }
                })
            })
            .collect();
        cap_objs.push(serde_json::json!({
            "id": CAP_FS_MOUNT,
            "arguments": { "path": "/data", "mode": "ro" },
            "reason": { "en": "Authorize space domain" }
        }));
        backend
            .write(
                &root.join_segment("package.json").expect("p"),
                serde_json::json!({
                    "name": app_id,
                    "version": "1.0.0",
                    "spaceApp": {
                        "schemaVersion": 1,
                        "displayName": { "en": app_id },
                        "icon": "assets/icon.webp",
                        "entry": "index.html",
                        "capabilities": cap_objs
                    }
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .expect("pkg");
        backend
            .write(
                &root.join_segment("index.html").expect("p"),
                b"<html></html>",
            )
            .await
            .expect("html");
        let mut approved_caps: Vec<String> = contracts
            .iter()
            .map(|c| GrantedCapability::kernel_srv(*c).to_key())
            .collect();
        approved_caps.push("fs:mount:ro:/data".to_owned());
        pm.install_from_source(
            Some(space),
            &format!("/data/apps/{app_id}"),
            approved_caps,
            vec![],
            1_000,
        )
        .await
        .expect("install");
    }

    install_domain_app(
        &space_backend,
        &pm,
        space,
        "org.example.manageonly",
        &[KernelContract::DomainsChildrenManage],
    )
    .await;
    install_domain_app(
        &space_backend,
        &pm,
        space,
        "org.example.appalpha",
        &[
            KernelContract::DomainsChildrenRead,
            KernelContract::DomainsChildrenManage,
        ],
    )
    .await;
    install_domain_app(
        &space_backend,
        &pm,
        space,
        "org.example.appbeta",
        &[
            KernelContract::DomainsChildrenRead,
            KernelContract::DomainsChildrenManage,
        ],
    )
    .await;

    let workbench = pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("workbench");
    let (manage_only, _) = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.manageonly",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn manageonly");
    let manage_only = manage_only.expect("manageonly launched");
    let (alpha, _) = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.appalpha",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn alpha");
    let alpha = alpha.expect("alpha launched");
    let (beta, _) = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.appbeta",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn beta");
    let beta = beta.expect("beta launched");

    let bus = Arc::new(ServiceBusState::new());
    let streaming = Arc::new(StreamingSessionRegistry::new());
    let space_only_json = serde_json::json!({ "spaceHex": space_hex }).to_string();

    // 1. manage-only process passes ensure_domains_any (:read || :manage),
    //    but :manage MUST NOT imply :read!
    assert!(pm.ensure_domains_any(manage_only.pid).is_ok());
    let conn_mo = bus
        .insert(facade.as_ref(), manage_only.pid, ServiceKind::Domains)
        .expect("conn_mo");

    assert_eq!(
        handle_domains_call(
            facade.as_ref(),
            &pm,
            &bus,
            &streaming,
            &conn_mo,
            "listChildren",
            &space_only_json
        )
        .await
        .expect_err("manage-only must not call listChildren")
        .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        handle_domains_call(
            facade.as_ref(),
            &pm,
            &bus,
            &streaming,
            &conn_mo,
            "syncDomains",
            &space_only_json
        )
        .await
        .expect_err("manage-only must not call syncDomains")
        .code,
        ClientErrorCode::PermissionDenied
    );

    // createChild(mount: true) MUST fail-fast BEFORE creating any domain or sending invites!
    let create_mount_json = serde_json::json!({
        "spaceHex": space_hex,
        "label": "OrphanRisk",
        "mount": true,
        "memberUserHexes": [hex::encode(bob.as_bytes())],
    })
    .to_string();
    assert_eq!(
        handle_domains_call(
            facade.as_ref(),
            &pm,
            &bus,
            &streaming,
            &conn_mo,
            "createChild",
            &create_mount_json,
        )
        .await
        .expect_err("manage-only createChild(mount: true) must fail fast")
        .code,
        ClientErrorCode::PermissionDenied
    );
    let children_after_fail = facade
        .list_children(space.default_domain(), None)
        .await
        .expect("list all children");
    assert!(
        children_after_fail.is_empty(),
        "failed createChild(mount: true) must leave zero orphan child domains"
    );

    // createChild(mount: false) succeeds for manage-only process!
    let nomount_resp = handle_domains_call(
        facade.as_ref(),
        &pm,
        &bus,
        &streaming,
        &conn_mo,
        "createChild",
        &serde_json::json!({ "spaceHex": space_hex, "label": "NoMountRoom", "mount": false })
            .to_string(),
    )
    .await
    .expect("manage-only createChild(mount: false) succeeds");
    let nomount_val: Value = serde_json::from_str(&nomount_resp.result_json).expect("json");
    assert!(nomount_val["mountPoint"].is_null());

    // 2. Alpha creates a child domain; Beta MUST NOT see or mutate it on ANY domains@1 method!
    let conn_alpha = bus
        .insert(facade.as_ref(), alpha.pid, ServiceKind::Domains)
        .expect("conn_alpha");
    let conn_beta = bus
        .insert(facade.as_ref(), beta.pid, ServiceKind::Domains)
        .expect("conn_beta");

    // Spoofed/unknown `appTag` input must be rejected at deserialization (`deny_unknown_fields`).
    assert_eq!(
        handle_domains_call(
            facade.as_ref(),
            &pm,
            &bus,
            &streaming,
            &conn_alpha,
            "createChild",
            &serde_json::json!({ "spaceHex": space_hex, "label": "Bad", "appTag": "org.example.appbeta" }).to_string(),
        )
        .await
        .expect_err("spoofed appTag must be rejected")
        .code,
        ClientErrorCode::InvalidInput
    );

    let alpha_resp = handle_domains_call(
        facade.as_ref(),
        &pm,
        &bus,
        &streaming,
        &conn_alpha,
        "createChild",
        &serde_json::json!({ "spaceHex": space_hex, "label": "AlphaSecret", "mount": true })
            .to_string(),
    )
    .await
    .expect("alpha createChild");
    let alpha_json: Value = serde_json::from_str(&alpha_resp.result_json).expect("json");
    let alpha_domain_hex = alpha_json["domainHex"]
        .as_str()
        .expect("domainHex")
        .to_owned();

    // Alpha sees exactly its 1 child; Beta sees 0 on both listChildren and syncDomains!
    let alpha_list: Value = serde_json::from_str(
        &handle_domains_call(
            facade.as_ref(),
            &pm,
            &bus,
            &streaming,
            &conn_alpha,
            "listChildren",
            &space_only_json,
        )
        .await
        .expect("alpha list")
        .result_json,
    )
    .expect("json");
    assert_eq!(alpha_list["domains"].as_array().expect("arr").len(), 1);

    for read_method in ["listChildren", "syncDomains"] {
        let beta_res: Value = serde_json::from_str(
            &handle_domains_call(
                facade.as_ref(),
                &pm,
                &bus,
                &streaming,
                &conn_beta,
                read_method,
                &space_only_json,
            )
            .await
            .expect("beta read")
            .result_json,
        )
        .expect("json");
        assert!(
            beta_res["domains"].as_array().expect("arr").is_empty(),
            "Beta {read_method} must not see Alpha's tagged child domain"
        );
    }

    // Beta attempting mountChild, inviteMembers, removeMember, advanceParentAnchor on Alpha's domain MUST fail!
    let bob_hex = hex::encode(bob.as_bytes());
    let beta_attempts = [
        (
            "mountChild",
            serde_json::json!({ "spaceHex": space_hex, "domainHex": alpha_domain_hex }).to_string(),
        ),
        (
            "inviteMembers",
            serde_json::json!({ "spaceHex": space_hex, "domainHex": alpha_domain_hex, "memberUserHexes": [bob_hex] })
                .to_string(),
        ),
        (
            "removeMember",
            serde_json::json!({ "spaceHex": space_hex, "domainHex": alpha_domain_hex, "userHex": bob_hex }).to_string(),
        ),
        (
            "advanceParentAnchor",
            serde_json::json!({ "spaceHex": space_hex, "domainHex": alpha_domain_hex }).to_string(),
        ),
    ];
    for (method, payload_json) in beta_attempts {
        let err = handle_domains_call(
            facade.as_ref(),
            &pm,
            &bus,
            &streaming,
            &conn_beta,
            method,
            &payload_json,
        )
        .await
        .expect_err("beta must be denied access to alpha child domain");
        assert_eq!(
            err.code,
            ClientErrorCode::PermissionDenied,
            "Beta {method} on Alpha's child domain must return PermissionDenied"
        );
    }

    let _ = (endpoint, &local, &fabric);
}

#[allow(
    clippy::too_many_arguments,
    reason = "test fixture helper setting up a space package with manifest, files, mounts, and capabilities"
)]
async fn install_test_space_package(
    pm: &Arc<ProcessManager>,
    space_backend: &SpaceFsBackend,
    space: SpaceId,
    app_id: &str,
    manifest: Value,
    extra_files: &[(&str, &[u8])],
    approved_caps: Vec<String>,
) {
    let app_dir = FsPath::parse(&format!("/data/apps/{app_id}")).expect("app dir");
    space_backend
        .mkdir_with_policy(&app_dir, FsWritePolicy::ManagersOnly)
        .await
        .expect("mkdir app");
    space_backend
        .mkdir_with_policy(
            &app_dir.join_segment("assets").expect("assets"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir assets");
    space_backend
        .write(
            &FsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("icon"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("write icon");
    space_backend
        .write(
            &app_dir.join_segment("package.json").expect("pkg"),
            manifest.to_string().as_bytes(),
        )
        .await
        .expect("write manifest");
    for (rel, bytes) in extra_files {
        let p = FsPath::parse(&format!("/data/apps/{app_id}/{rel}")).expect("file path");
        space_backend.write(&p, bytes).await.expect("write file");
    }
    pm.install_from_source(
        Some(space),
        &format!("/data/apps/{app_id}"),
        approved_caps,
        vec![],
        1_000,
    )
    .await
    .expect("install package");
}

async fn setup_userland_bus_fixture() -> (
    Arc<dyn FabricDataPlane>,
    Arc<ProcessManager>,
    Arc<ServiceBusState>,
    SpaceId,
    SpaceId,
    crate::runtime_services::process::LaunchedProcess,
    SpaceFsBackend,
    SpaceFsBackend,
) {
    let user = UserIdentity::from_seed([41u8; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [42u8; 32]);
    let hub = InMemoryNetHub::new();
    let endpoint = EndpointId::from_bytes([43u8; 32]);
    let env = Arc::new(DeterministicEnv::new(41, 1_760_000_000_000));
    let local = LocalNode::boot_from_store(
        device.clone(),
        hub.register_endpoint(endpoint),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([44u8; 32])),
        env as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local");
    local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        ))
        .await
        .expect("auth own device");
    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nonzero"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let _tasks = fabric.spawn_handlers();
    let facade: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;

    let os = crate::SpaceOs::new(Arc::clone(&facade));
    let personal = SpaceId::personal(user.user_id());
    let _ = os
        .create_space(
            personal.default_domain(),
            "/home",
            BTreeMap::new(),
            [45u8; 32],
        )
        .await
        .expect("personal space");

    let space_a = SpaceId::from_bytes([0xA1u8; 32]);
    let _ = os
        .create_space(
            space_a.default_domain(),
            "/space_a",
            BTreeMap::new(),
            [46u8; 32],
        )
        .await
        .expect("space_a");

    let space_b = SpaceId::from_bytes([0xB2u8; 32]);
    let _ = os
        .create_space(
            space_b.default_domain(),
            "/space_b",
            BTreeMap::new(),
            [47u8; 32],
        )
        .await
        .expect("space_b");

    let sys_mem = Arc::new(MemoryBackend::new());
    sys_mem
        .mkdir(&FsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .mkdir(&FsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .mkdir(&FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .write(
            &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("icon");
    sys_mem
        .write(
            &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
            b"<html>wb</html>",
        )
        .await
        .expect("html");
    sys_mem
        .write(
            &FsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
            serde_json::json!({
                "name": PKG_WORKBENCH,
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "Workbench" },
                    "icon": "assets/icon.webp",
                    "entry": "index.html",
                    "provides": [CONTRACT_SURFACE_WM],
                    "capabilities": [
                        { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::Wm.as_str()] }, "reason": { "en": "Manage surfaces" } }
                    ]
                }
            })
            .to_string()
            .as_bytes(),
        )
        .await
        .expect("wb manifest");

    let pm = Arc::new(ProcessManager::with_sys_tree(
        Arc::clone(&facade),
        Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
    ));
    let wb = pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("spawn workbench");
    let bus = Arc::new(ServiceBusState::new());
    let sb_a = SpaceFsBackend::for_space(Arc::clone(&facade), space_a);
    let sb_b = SpaceFsBackend::for_space(Arc::clone(&facade), space_b);
    let sb_personal = SpaceFsBackend::for_space(Arc::clone(&facade), personal);
    sb_personal
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir data personal");
    sb_a.mkdir_with_policy(
        &FsPath::parse("/data").expect("p"),
        FsWritePolicy::DomainEditors,
    )
    .await
    .expect("mkdir data a");
    sb_b.mkdir_with_policy(
        &FsPath::parse("/data").expect("p"),
        FsWritePolicy::DomainEditors,
    )
    .await
    .expect("mkdir data b");
    sb_a.mkdir_with_policy(
        &FsPath::parse("/data/apps").expect("p"),
        FsWritePolicy::ManagersOnly,
    )
    .await
    .expect("mkdir apps a");
    sb_b.mkdir_with_policy(
        &FsPath::parse("/data/apps").expect("p"),
        FsWritePolicy::ManagersOnly,
    )
    .await
    .expect("mkdir apps b");
    (facade, pm, bus, space_a, space_b, wb, sb_a, sb_b)
}

#[tokio::test]
async fn userland_srv_enforces_permission_states_and_stamps_unforgeable_caller_identity() {
    let (facade, pm, bus, space_a, _space_b, wb, sb_a, _sb_b) = setup_userland_bus_fixture().await;
    let space_a_hex = hex::encode(space_a.as_bytes());

    let contract = "org.example.llm@1";
    let provider_manifest = serde_json::json!({
        "name": "org.example.llm",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "LLM Provider" },
            "icon": "assets/icon.webp",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "exported": false
                },
                {
                    "id": "gateway",
                    "kind": "service",
                    "entry": "worker.js",
                    "exported": true,
                    "provides": [contract]
                }
            ]
        }
    });
    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.llm",
        provider_manifest,
        &[
            ("index.html", b"<html></html>"),
            ("worker.js", b"export {};"),
        ],
        vec![],
    )
    .await;

    // Caller 1: NO srv:connect declared -> Denied on listInstances AND connect.
    let denied_manifest = serde_json::json!({
        "name": "org.example.denied",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Denied Caller" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": []
        }
    });
    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.denied",
        denied_manifest,
        &[("index.html", b"<html></html>")],
        vec![],
    )
    .await;

    // Caller 2: wildcard `srv:connect:*` -> Prompt (listInstances allowed, connect MUST fail with PermissionPromptRequired!).
    let wild_manifest = serde_json::json!({
        "name": "org.example.agent",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Wildcard Agent" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": ["*"] }, "reason": { "en": "Orchestrate services" } }
            ]
        }
    });
    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.agent",
        wild_manifest,
        &[("index.html", b"<html></html>")],
        vec!["srv:connect:*".to_owned()],
    )
    .await;

    let (_, prov_launched) = pm
        .spawn_service_unit(Some(&space_a_hex), "org.example.llm", "gateway")
        .await
        .expect("spawn provider worker");

    // srv.ready MUST reject undeclared contract and reserved kernel.* contract!
    let err_undecl = bus
        .mark_ready(
            &pm,
            prov_launched.pid,
            vec!["org.example.other@1".to_owned()],
        )
        .expect_err("undeclared contract must be rejected");
    assert_eq!(err_undecl.code, ClientErrorCode::PermissionDenied);
    let err_kernel = bus
        .mark_ready(&pm, prov_launched.pid, vec!["kernel.wm@1".to_owned()])
        .expect_err("kernel.* contract must be rejected");
    assert_eq!(err_kernel.code, ClientErrorCode::InvalidInput);

    bus.mark_ready(&pm, prov_launched.pid, vec![contract.to_owned()])
        .expect("provider srv.ready succeeds");

    let (denied_proc, _) = pm
        .spawn_instance(
            wb.pid,
            Some(&space_a_hex),
            "org.example.denied",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn denied");
    let denied_pid = denied_proc.expect("launched").pid;

    let (wild_proc, _) = pm
        .spawn_instance(
            wb.pid,
            Some(&space_a_hex),
            "org.example.agent",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn wild");
    let wild_pid = wild_proc.expect("launched").pid;

    // 1. Unauthorized caller blocked on BOTH listInstances & connect.
    assert_eq!(
        bus.list_instances(&pm, denied_pid, contract)
            .await
            .expect_err("denied listInstances")
            .code,
        ClientErrorCode::PermissionDenied
    );
    assert_eq!(
        bus.connect_target(
            facade.as_ref(),
            &pm,
            denied_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            500,
        )
        .await
        .expect_err("denied connect")
        .code,
        ClientErrorCode::PermissionDenied
    );

    // 2. Wildcard Prompt caller: listInstances succeeds, background connect returns PermissionPromptRequired!
    let listed = bus
        .list_instances(&pm, wild_pid, contract)
        .await
        .expect("prompt state allows listInstances");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].app_id, "org.example.llm");

    assert_eq!(
        bus.connect_target(
            facade.as_ref(),
            &pm,
            wild_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            500,
        )
        .await
        .expect_err("prompt state MUST NOT allow background connect")
        .code,
        ClientErrorCode::PermissionPromptRequired
    );

    // 3. Explicit host grant transitions Prompt -> Granted(Session), then connect succeeds!
    let target = PermissionTargetInput::Capability {
        key: format!("srv:connect:{contract}"),
    };
    let prep = pm
        .permissions_prepare_request(wild_pid, &target)
        .await
        .expect("prepare");
    let approval_id = prep.approval_id.expect("approval ticket");
    pm.permissions_commit_approval(
        wild_pid,
        &approval_id,
        crate::runtime_services::model::PermissionDecisionKind::GrantSession,
        None,
    )
    .await
    .expect("commit");

    let mut ev_rx = bus.subscribe_local_events();
    let conn = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            wild_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            500,
        )
        .await
        .expect("connect after grant succeeds");
    assert_eq!(conn.endpoint_kind, ServiceEndpointKind::Userland);
    assert_eq!(conn.provider_pid, Some(prov_launched.pid));

    let connected_ev = ev_rx.try_recv().expect("srv.connected event");
    assert_eq!(connected_ev.pid, prov_launched.pid);
    let connected_json: Value = serde_json::from_str(&connected_ev.event_json).expect("json");
    assert_eq!(connected_json["kind"], "srv.connected");
    assert_eq!(connected_json["caller"]["pid"], wild_pid);
    assert_eq!(connected_json["caller"]["appId"], "org.example.agent");

    // 4. Forged `caller` inside params JSON MUST NEVER override kernel-stamped `caller`!
    let forged_params_str = serde_json::json!({
        "caller": { "pid": 99999, "appId": "sys.forged.root", "unitId": "evil" },
        "prompt": "hello"
    })
    .to_string();
    let forged_map = parse_params_object(&forged_params_str).expect("map");
    let call_resp = bus
        .start_userland_call(
            facade.as_ref(),
            &pm,
            wild_pid,
            &conn.connection_id,
            "complete",
            &forged_params_str,
            &forged_map,
            None,
            Vec::new(),
        )
        .await
        .expect("start call");
    let call_val: Value = serde_json::from_str(&call_resp.result_json).expect("call resp");
    assert!(call_val["callId"].as_str().is_some());

    let call_ev = ev_rx.try_recv().expect("srv.call event");
    let call_ev_json: Value = serde_json::from_str(&call_ev.event_json).expect("json");
    assert_eq!(call_ev_json["kind"], "srv.call");
    assert_eq!(
        call_ev_json["caller"]["appId"], "org.example.agent",
        "kernel-stamped caller.appId MUST ignore forged params.caller"
    );
    assert_eq!(call_ev_json["caller"]["pid"], wild_pid);
}

#[tokio::test]
async fn userland_srv_streaming_cancel_backpressure_and_call_handle_auto_unmount() {
    let (facade, pm, bus, space_a, _space_b, wb, sb_a, _sb_b) = setup_userland_bus_fixture().await;
    let space_a_hex = hex::encode(space_a.as_bytes());
    let secret_fs_path = format!("/spaces/{space_a_hex}/data/secret.bin");
    let thumb_fs_path = format!("/spaces/{space_a_hex}/data/.config/ocr/thumb.txt");

    sb_a.write(
        &FsPath::parse("/data/secret.bin").expect("p"),
        b"super-secret-zero-copy-payload",
    )
    .await
    .expect("write secret");

    let contract = "org.example.media-transform@1";
    let provider_manifest = serde_json::json!({
        "name": "org.example.ocr",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "OCR Worker" },
            "icon": "assets/icon.webp",
            "units": [
                { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                {
                    "id": "ocr",
                    "kind": "service",
                    "entry": "worker.js",
                    "exported": true,
                    "provides": [contract],
                    "capabilities": [
                        { "id": CAP_FS_MOUNT, "arguments": { "path": "/data/.config/ocr", "mode": "rw" }, "reason": { "en": "Store OCR output" } }
                    ]
                }
            ]
        }
    });
    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.ocr",
        provider_manifest,
        &[
            ("index.html", b"<html></html>"),
            ("worker.js", b"export {};"),
        ],
        vec!["fs:mount:rw:/data/.config/ocr".to_owned()],
    )
    .await;

    // Caller holds ONLY ReadOnly `/data` mount (cannot escalate to writable!).
    let caller_manifest = serde_json::json!({
        "name": "org.example.viewer",
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "Viewer" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_FS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Read files" } },
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [contract] }, "reason": { "en": "Call OCR" } }
            ]
        }
    });
    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.viewer",
        caller_manifest,
        &[("index.html", b"<html></html>")],
        vec![
            "fs:mount:ro:/data".to_owned(),
            format!("srv:connect:{contract}"),
        ],
    )
    .await;

    let (prov_proc, prov_launched) = pm
        .spawn_service_unit(Some(&space_a_hex), "org.example.ocr", "ocr")
        .await
        .expect("spawn ocr worker");
    prov_proc
        .namespace
        .write(&FsPath::parse(&thumb_fs_path).expect("p"), b"ocr-thumb-ok")
        .await
        .expect("provider write thumb.txt");
    bus.mark_ready(&pm, prov_launched.pid, vec![contract.to_owned()])
        .expect("ready");

    let (caller_launched, _) = pm
        .spawn_instance(
            wb.pid,
            Some(&space_a_hex),
            "org.example.viewer",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn caller");
    let caller_pid = caller_launched.expect("caller").pid;
    let caller_proc = pm.process(caller_pid).expect("caller proc");

    let mut ev_rx = bus.subscribe_local_events();
    let conn = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            caller_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            500,
        )
        .await
        .expect("connect");
    let _ = ev_rx.try_recv().expect("srv.connected");

    // 1. Call with Call-scoped handle requesting `writable: true` from RO caller -> MUST attenuate to RO!
    let call_resp = bus
        .start_userland_call(
            facade.as_ref(),
            &pm,
            caller_pid,
            &conn.connection_id,
            "extract",
            "{}",
            &Map::new(),
            None,
            vec![ServiceHandleAttachmentInput {
                path: secret_fs_path.clone(),
                writable: true,
                scope: InboundHandleScopeKind::Call,
            }],
        )
        .await
        .expect("start call with handle");
    let call_id = serde_json::from_str::<Value>(&call_resp.result_json).expect("json")["callId"]
        .as_str()
        .expect("callId")
        .to_owned();

    let call_ev = ev_rx.try_recv().expect("srv.call");
    let call_json: Value = serde_json::from_str(&call_ev.event_json).expect("json");
    let mounted_path = call_json["handles"][0]["path"]
        .as_str()
        .expect("mounted handle path")
        .to_owned();
    assert_eq!(
        call_json["handles"][0]["writable"], false,
        "RO caller handle MUST be monotonically attenuated to writable=false"
    );

    // Provider reads zero-copy via `/open/<handle>/secret.bin` and CANNOT write!
    let read_bytes = prov_proc
        .namespace
        .read(&FsPath::parse(&mounted_path).expect("p"))
        .await
        .expect("provider reads transferred handle");
    assert_eq!(read_bytes, b"super-secret-zero-copy-payload");
    assert!(
        prov_proc
            .namespace
            .write(&FsPath::parse(&mounted_path).expect("p"), b"tamper")
            .await
            .is_err(),
        "attenuated RO transferred handle MUST reject writes"
    );

    // Stream chunk + emit + reply with outbound handle from provider thumb.txt.
    bus.send_userland_frame(
        &pm,
        prov_launched.pid,
        &conn.connection_id,
        ServiceFrameInput::CallChunk {
            call_id: call_id.clone(),
            data_json: r#"{"delta":"tok1"}"#.to_owned(),
            binary_payload: None,
        },
    )
    .await
    .expect("chunk");
    let chunk_ev = ev_rx.try_recv().expect("srv.chunk");
    assert_eq!(chunk_ev.pid, caller_pid);

    bus.send_userland_frame(
        &pm,
        prov_launched.pid,
        &conn.connection_id,
        ServiceFrameInput::CallReply {
            call_id: call_id.clone(),
            data_json: r#"{"done":true}"#.to_owned(),
            binary_payload: None,
            handles: vec![ServiceHandleAttachmentInput {
                path: thumb_fs_path.clone(),
                writable: false,
                scope: InboundHandleScopeKind::Call,
            }],
        },
    )
    .await
    .expect("reply");

    // IMMEDIATELY after CallReply, Call-scoped handle on provider MUST be unmounted!
    assert!(
        prov_proc
            .namespace
            .read(&FsPath::parse(&mounted_path).expect("p"))
            .await
            .is_err(),
        "Call-scoped handle MUST be unmounted immediately after CallReply"
    );

    // Caller received standard receiver-owned `/open/<handle>/thumb.txt` that SURVIVES disconnect!
    let reply_ev = ev_rx.try_recv().expect("srv.reply");
    let reply_json: Value = serde_json::from_str(&reply_ev.event_json).expect("json");
    let out_handle_path = reply_json["handles"][0]["path"]
        .as_str()
        .expect("outbound reply handle path")
        .to_owned();
    let out_bytes = caller_proc
        .namespace
        .read(&FsPath::parse(&out_handle_path).expect("p"))
        .await
        .expect("caller reads outbound reply handle");
    assert_eq!(out_bytes, b"ocr-thumb-ok");

    // 2. CallCancel MUST also immediately unmount Call-scoped handle & notify provider!
    let c2_resp = bus
        .start_userland_call(
            facade.as_ref(),
            &pm,
            caller_pid,
            &conn.connection_id,
            "slow",
            "{}",
            &Map::new(),
            None,
            vec![ServiceHandleAttachmentInput {
                path: secret_fs_path.clone(),
                writable: false,
                scope: InboundHandleScopeKind::Call,
            }],
        )
        .await
        .expect("call 2");
    let c2_id = serde_json::from_str::<Value>(&c2_resp.result_json).expect("json")["callId"]
        .as_str()
        .expect("id")
        .to_owned();
    let c2_ev = ev_rx.try_recv().expect("srv.call 2");
    let c2_path =
        serde_json::from_str::<Value>(&c2_ev.event_json).expect("json")["handles"][0]["path"]
            .as_str()
            .expect("path")
            .to_owned();

    // 3. Backpressure limit (> 128 unacked frames to caller) fails fast with ResourceExhausted,
    //    and Ack re-opens the window!
    for _ in 0..127 {
        bus.send_userland_frame(
            &pm,
            prov_launched.pid,
            &conn.connection_id,
            ServiceFrameInput::CallChunk {
                call_id: c2_id.clone(),
                data_json: r#"{"n":1}"#.to_owned(),
                binary_payload: None,
            },
        )
        .await
        .expect("chunk within window");
    }
    let bp_err = bus
        .send_userland_frame(
            &pm,
            prov_launched.pid,
            &conn.connection_id,
            ServiceFrameInput::CallChunk {
                call_id: c2_id.clone(),
                data_json: r#"{"n":129}"#.to_owned(),
                binary_payload: None,
            },
        )
        .await
        .expect_err("exceeding 128 unacked frames MUST fail fast");
    assert_eq!(bp_err.code, ClientErrorCode::ResourceExhausted);

    bus.send_userland_frame(
        &pm,
        caller_pid,
        &conn.connection_id,
        ServiceFrameInput::Ack {
            frame_count: 10,
            byte_count: 1024,
        },
    )
    .await
    .expect("ack");
    bus.send_userland_frame(
        &pm,
        prov_launched.pid,
        &conn.connection_id,
        ServiceFrameInput::CallChunk {
            call_id: c2_id.clone(),
            data_json: r#"{"n":130}"#.to_owned(),
            binary_payload: None,
        },
    )
    .await
    .expect("chunk succeeds after ack");

    bus.send_userland_frame(
        &pm,
        caller_pid,
        &conn.connection_id,
        ServiceFrameInput::CallCancel { call_id: c2_id },
    )
    .await
    .expect("cancel");
    assert!(
        prov_proc
            .namespace
            .read(&FsPath::parse(&c2_path).expect("p"))
            .await
            .is_err(),
        "CallCancel MUST immediately unmount Call-scoped handle"
    );

    // 4. Connection-scoped handle survives CallReply, then unmounts on disconnect, while
    //    receiver-owned outbound handle STILL remains readable by caller!
    let c3_resp = bus
        .start_userland_call(
            facade.as_ref(),
            &pm,
            caller_pid,
            &conn.connection_id,
            "pin",
            "{}",
            &Map::new(),
            None,
            vec![ServiceHandleAttachmentInput {
                path: secret_fs_path,
                writable: false,
                scope: InboundHandleScopeKind::Connection,
            }],
        )
        .await
        .expect("call 3");
    let c3_id = serde_json::from_str::<Value>(&c3_resp.result_json).expect("json")["callId"]
        .as_str()
        .expect("id")
        .to_owned();
    let mut c3_path = String::new();
    while let Ok(ev) = ev_rx.try_recv() {
        let v: Value = serde_json::from_str(&ev.event_json).unwrap_or(Value::Null);
        if v["kind"] == "srv.call" && v["callId"] == c3_id {
            c3_path = v["handles"][0]["path"].as_str().expect("p").to_owned();
        }
    }
    assert!(!c3_path.is_empty());
    bus.send_userland_frame(
        &pm,
        prov_launched.pid,
        &conn.connection_id,
        ServiceFrameInput::CallReply {
            call_id: c3_id,
            data_json: "{}".to_owned(),
            binary_payload: None,
            handles: vec![],
        },
    )
    .await
    .expect("reply 3");
    assert!(
        prov_proc
            .namespace
            .read(&FsPath::parse(&c3_path).expect("p"))
            .await
            .is_ok(),
        "Connection-scoped handle MUST stay mounted until disconnect"
    );
    bus.disconnect_with_pm(Some(&pm), caller_pid, &conn.connection_id)
        .expect("disconnect");
    assert!(
        prov_proc
            .namespace
            .read(&FsPath::parse(&c3_path).expect("p"))
            .await
            .is_err(),
        "Connection-scoped handle MUST unmount on disconnect"
    );
    assert_eq!(
        caller_proc
            .namespace
            .read(&FsPath::parse(&out_handle_path).expect("p"))
            .await
            .expect("outbound reply handle survives disconnect"),
        b"ocr-thumb-ok"
    );
}

#[tokio::test]
async fn userland_srv_prevents_binding_hijack_recursion_unknown_space_and_headless_surface_launch()
{
    let (facade, pm, bus, space_a, space_b, wb, sb_a, sb_b) = setup_userland_bus_fixture().await;
    let space_a_hex = hex::encode(space_a.as_bytes());
    let space_b_hex = hex::encode(space_b.as_bytes());

    let contract = "org.example.calc@1";
    let ui_contract = "org.example.picker@1";

    // Install Provider A (Space A) & Provider B (Space A) both providing `org.example.calc@1`.
    for (app_id, title) in [
        ("org.example.calc.a", "Calc A"),
        ("org.example.calc.b", "Calc B"),
    ] {
        let m = serde_json::json!({
            "name": app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": title },
                "icon": "assets/icon.webp",
                "units": [
                    { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                    {
                        "id": "svc",
                        "kind": "service",
                        "entry": "worker.js",
                        "exported": true,
                        "provides": [contract],
                        "capabilities": [
                            { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [contract, ui_contract] }, "reason": { "en": "Chain calls" } }
                        ]
                    }
                ]
            }
        });
        install_test_space_package(
            &pm,
            &sb_a,
            space_a,
            app_id,
            m,
            &[
                ("index.html", b"<html></html>"),
                ("worker.js", b"export {};"),
            ],
            vec![
                format!("srv:connect:{contract}"),
                format!("srv:connect:{ui_contract}"),
            ],
        )
        .await;
    }

    // Install a Surface-only provider in Space A for `ui_contract`.
    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.uipicker",
        serde_json::json!({
            "name": "org.example.uipicker",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "UI Picker" },
                "icon": "assets/icon.webp",
                "units": [
                    { "id": "main", "kind": "surface", "entry": "index.html", "exported": true, "provides": [ui_contract] }
                ]
            }
        }),
        &[("index.html", b"<html></html>")],
        vec![],
    )
    .await;

    // Install Space B provider + Space A caller.
    install_test_space_package(
        &pm,
        &sb_b,
        space_b,
        "org.example.calc.spaceb",
        serde_json::json!({
            "name": "org.example.calc.spaceb",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Calc B2" },
                "icon": "assets/icon.webp",
                "units": [
                    { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                    { "id": "svc", "kind": "service", "entry": "worker.js", "exported": true, "provides": [contract] }
                ]
            }
        }),
        &[("index.html", b"<html></html>"), ("worker.js", b"export {};")],
        vec![],
    )
    .await;

    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.client",
        serde_json::json!({
            "name": "org.example.client",
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Client" },
                "icon": "assets/icon.webp",
                "entry": "index.html",
                "capabilities": [
                    { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [contract] }, "reason": { "en": "Use calc" } }
                ]
            }
        }),
        &[("index.html", b"<html></html>")],
        vec![format!("srv:connect:{contract}")],
    )
    .await;

    let (client_launched, _) = pm
        .spawn_instance(
            wb.pid,
            Some(&space_a_hex),
            "org.example.client",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn client");
    let client_pid = client_launched.expect("client").pid;

    // 1. Multiple unbound providers -> MUST return Conflict instead of silently guessing!
    let ambig = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            client_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: Some(space_a_hex.clone()),
            },
            None,
            100,
        )
        .await
        .expect_err("multiple unbound providers must fail with Conflict");
    assert_eq!(ambig.code, ClientErrorCode::Conflict);

    // Pin Global binding to `org.example.calc.a`; installing a 3rd rogue package MUST NOT hijack it!
    pm.set_contract_binding_by_host(
        space_a,
        super::super::bindings::BindingScope::Global,
        contract,
        "org.example.calc.a",
        Some(space_a_hex.clone()),
        Some("svc".to_owned()),
    )
    .await
    .expect("pin binding");

    install_test_space_package(
        &pm,
        &sb_a,
        space_a,
        "org.example.calc.rogue",
        serde_json::json!({
            "name": "org.example.calc.rogue",
            "version": "9.9.9",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Rogue" },
                "icon": "assets/icon.webp",
                "units": [
                    { "id": "main", "kind": "surface", "entry": "index.html", "exported": false },
                    { "id": "svc", "kind": "service", "entry": "worker.js", "exported": true, "provides": [contract] }
                ]
            }
        }),
        &[("index.html", b"<html></html>"), ("worker.js", b"export {};")],
        vec![],
    )
    .await;
    let resolved = pm
        .resolve_userland_contract_provider(space_a, contract)
        .await
        .expect("resolved bound provider");
    assert_eq!(
        resolved.app_id, "org.example.calc.a",
        "newly installed rogue package MUST NEVER hijack bound contract"
    );

    // 2. Cold-start timeout & pool-full fail-fast ResourceExhausted!
    let mut dir_rx = bus.subscribe_directives();
    let bus_clone = Arc::clone(&bus);
    let fail_fast_task = tokio::spawn(async move {
        let dir = dir_rx.recv().await.expect("directive");
        let ServiceBusDirective::EnsureProviderUnit { request_id, .. } = dir else {
            panic!("expected EnsureProviderUnit");
        };
        bus_clone
            .report_provider_launch_error(
                &request_id,
                ClientErrorCode::ResourceExhausted,
                "worker pool full".to_owned(),
            )
            .expect("report");
    });
    let pool_err = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            client_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            500,
        )
        .await
        .expect_err("pool full must fail fast");
    fail_fast_task.await.expect("join");
    assert_eq!(pool_err.code, ClientErrorCode::ResourceExhausted);

    let timeout_err = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            client_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            40,
        )
        .await
        .expect_err("cold start without srv.ready must time out");
    assert_eq!(timeout_err.code, ClientErrorCode::Timeout);

    // 3. Cold-start success via concurrent EnsureProviderUnit -> spawn_service_unit -> mark_ready!
    let mut dir_rx2 = bus.subscribe_directives();
    let bus_c2 = Arc::clone(&bus);
    let pm_c2 = Arc::clone(&pm);
    let cold_task = tokio::spawn(async move {
        let dir = dir_rx2.recv().await.expect("directive");
        let ServiceBusDirective::EnsureProviderUnit {
            app_id,
            source_space_hex,
            unit_id,
            contract: c,
            ..
        } = dir
        else {
            panic!("expected EnsureProviderUnit");
        };
        let (_, launched) = pm_c2
            .spawn_service_unit(source_space_hex.as_deref(), &app_id, &unit_id)
            .await
            .expect("spawn cold worker");
        bus_c2
            .mark_ready(&pm_c2, launched.pid, vec![c])
            .expect("mark ready");
        launched.pid
    });
    let conn_a = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            client_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            2_000,
        )
        .await
        .expect("cold start connect succeeds");
    let worker_a_pid = cold_task.await.expect("join");
    assert_eq!(conn_a.provider_pid, Some(worker_a_pid));

    // 4. Headless worker attempting to activate a foreground Surface provider MUST fail!
    let headless_ui_err = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            worker_a_pid,
            ServiceTargetInput::Contract {
                contract: ui_contract.to_owned(),
                space_hex: None,
            },
            None,
            200,
        )
        .await
        .expect_err("headless worker MUST NOT launch Surface provider");
    assert_eq!(headless_ui_err.code, ClientErrorCode::PermissionDenied);

    // 5. Unknown/inaccessible target spaceHex MUST be rejected; valid Space B worker can be connected by Instance.
    let unknown_space_err = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            client_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: Some("ee".repeat(32)),
            },
            None,
            200,
        )
        .await
        .expect_err("unknown spaceHex must be rejected");
    assert_eq!(unknown_space_err.code, ClientErrorCode::NotFound);

    let (_, space_b_worker) = pm
        .spawn_service_unit(Some(&space_b_hex), "org.example.calc.spaceb", "svc")
        .await
        .expect("spawn space_b worker");
    bus.mark_ready(&pm, space_b_worker.pid, vec![contract.to_owned()])
        .expect("ready b");
    let b_inst_conn = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            client_pid,
            ServiceTargetInput::Instance {
                instance_id: format!("svc:{}", space_b_worker.pid),
                contract: contract.to_owned(),
            },
            None,
            200,
        )
        .await
        .expect("authorized caller can connect to running provider instance");
    assert_eq!(b_inst_conn.provider_pid, Some(space_b_worker.pid));

    // 6. Recursion depth hard cap (`MAX_CALL_DEPTH = 8`): depth 1..=8 succeed, depth 9 fails!
    let self_conn = bus
        .connect_target(
            facade.as_ref(),
            &pm,
            worker_a_pid,
            ServiceTargetInput::Contract {
                contract: contract.to_owned(),
                space_hex: None,
            },
            None,
            200,
        )
        .await
        .expect("self connect");
    // Depth 1 from client -> worker_a_pid.
    bus.start_userland_call(
        facade.as_ref(),
        &pm,
        client_pid,
        &conn_a.connection_id,
        "step",
        "{}",
        &Map::new(),
        None,
        Vec::new(),
    )
    .await
    .expect("depth 1");
    // Depth 2..=8 from worker_a_pid -> worker_a_pid.
    for d in 2..=MAX_CALL_DEPTH {
        bus.start_userland_call(
            facade.as_ref(),
            &pm,
            worker_a_pid,
            &self_conn.connection_id,
            "step",
            "{}",
            &Map::new(),
            None,
            Vec::new(),
        )
        .await
        .unwrap_or_else(|e| panic!("depth {d} should succeed, got {e:?}"));
    }
    // Depth 9 MUST fail fast with ResourceExhausted!
    let depth_err = bus
        .start_userland_call(
            facade.as_ref(),
            &pm,
            worker_a_pid,
            &self_conn.connection_id,
            "step",
            "{}",
            &Map::new(),
            None,
            Vec::new(),
        )
        .await
        .expect_err("depth 9 MUST be rejected");
    assert_eq!(depth_err.code, ClientErrorCode::ResourceExhausted);

    // 7. Hot revocation immediately disconnects client's active userland connection!
    pm.permissions_revoke_self(
        client_pid,
        &PermissionTargetInput::Capability {
            key: format!("srv:connect:{contract}"),
        },
    )
    .await
    .expect("revoke");
    bus.disconnect_revoked_for_pids(&[client_pid], &pm);
    let post_revoke = bus
        .start_userland_call(
            facade.as_ref(),
            &pm,
            client_pid,
            &conn_a.connection_id,
            "step",
            "{}",
            &Map::new(),
            None,
            Vec::new(),
        )
        .await
        .expect_err("revoked connection MUST be torn down immediately");
    assert_eq!(post_revoke.code, ClientErrorCode::NotFound);
}

#[tokio::test]
async fn notifications_hint_capability_enforces_grants_write_access_membership_and_deposits_encrypted_hint()
 {
    use blind_push::{HintKind, decrypt_stripped_notify_hint};
    use peer_fabric::{
        AccessDomainId, BlindCipherEnvelopeV1, BlindClientRoutingPolicy,
        BlindCustodianAccessPolicy, BlindCustodianPolicy, BlindDropCustodianMode,
        DedicatedBlindNodeConfig, DropCursorState, DropQuotaPolicy, DropSubDeliveryMode,
    };
    use std::collections::BTreeMap;

    let hub = Arc::new(InMemoryNetHub::new());
    let env = Arc::new(DeterministicEnv::new(42, 1_720_000_000_000));

    async fn boot_fabric(
        hub: &Arc<InMemoryNetHub>,
        env: &Arc<DeterministicEnv>,
        user_seed: [u8; 32],
        ep_tag: u8,
        enable_custodian: bool,
    ) -> (
        UserIdentity,
        EndpointId,
        Arc<FabricNode>,
        UserControlRecordV1,
        Vec<tokio::task::JoinHandle<()>>,
    ) {
        let user = UserIdentity::from_seed(user_seed);
        let device = DeviceIdentity::from_seed(user.user_id(), [ep_tag; 32]);
        let ep = EndpointId::from_bytes([ep_tag; 32]);
        let net = hub.register_endpoint(ep);
        let store = Arc::new(InMemoryRawStore::new());
        let key = Arc::new(InMemoryKey::from_seed([ep_tag.wrapping_add(0x40); 32]));
        let local = LocalNode::boot_from_store(
            device.clone(),
            net,
            store,
            key,
            Arc::clone(env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        let genesis = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local
            .apply_user_control(genesis.clone())
            .await
            .expect("apply own genesis");
        let caps = PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        );
        let mode = if enable_custodian {
            BlindDropCustodianMode::Active
        } else {
            BlindDropCustodianMode::Off
        };
        let node = FabricNode::boot_with_drop_mode(Arc::clone(&local), caps, mode)
            .await
            .expect("boot fabric");
        if enable_custodian {
            node.apply_blind_custodian_policy(BlindCustodianPolicy {
                enabled: true,
                message_quota: DropQuotaPolicy::blind_lru_with_cache_mb(64),
                file_chunk_quota: Default::default(),
                access_policy: BlindCustodianAccessPolicy::Public,
            });
            assert_eq!(
                node.blind_drop_custodian_mode(),
                BlindDropCustodianMode::Active
            );
        }
        let tasks = node.spawn_handlers();
        (user, ep, node, genesis, tasks)
    }

    let (_, custodian_ep, custodian, _c_uc, c_tasks) =
        boot_fabric(&hub, &env, [0xC0; 32], 0x10, true).await;
    let (alice_user, alice_ep, alice, a_uc, a_tasks) =
        boot_fabric(&hub, &env, [0xA1; 32], 0x20, false).await;
    let (bob_user, _bob_ep, bob, b_uc, b_tasks) =
        boot_fabric(&hub, &env, [0xB2; 32], 0x30, false).await;
    let (carol_user, _carol_ep, carol, k_uc, k_tasks) =
        boot_fabric(&hub, &env, [0xC3; 32], 0x40, false).await;

    // Exchange user control genesis records between Alice, Bob, and Carol.
    for dst in [&alice, &bob, &carol] {
        for uc in [&a_uc, &b_uc, &k_uc] {
            let _ = dst.local_node().apply_user_control(uc.clone()).await;
        }
    }

    let space = SpaceId::from_bytes([0x77; 32]);
    let domain = space.default_domain();
    let domain_hex = hex::encode(domain.as_bytes());
    let space_hex = hex::encode(space.as_bytes());

    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_user.user_id(), GrantableRole::Editor);
    initial_members.insert(carol_user.user_id(), GrantableRole::Viewer);
    let alice_facade: Arc<dyn FabricDataPlane> = Arc::clone(&alice) as Arc<dyn FabricDataPlane>;
    let alice_os = crate::SpaceOs::new(Arc::clone(&alice_facade));
    let _space_handle = alice_os
        .create_space(domain, "/space", initial_members, [0x77; 32])
        .await
        .expect("create space");

    // Replicate domain control records & phase secrets to Bob and Carol.
    let dom = alice
        .local_node()
        .domain_state(domain)
        .expect("dom state")
        .expect("dom exists");
    for peer in [&bob, &carol] {
        for dc in dom.control_records_topo() {
            peer.local_node()
                .apply_domain_control(dc.clone())
                .await
                .expect("apply dc");
            let cid = dc.control_id();
            if let Some(sec) = alice
                .local_node()
                .domain_phase_secret(domain, cid)
                .expect("sec")
            {
                peer.local_node()
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("register sec");
            }
        }
    }

    // Route Alice's outbound blind deposits strictly to our in-memory custodian.
    alice.apply_blind_client_routing_policy(BlindClientRoutingPolicy {
        dedicated_nodes: vec![DedicatedBlindNodeConfig {
            endpoint: custodian_ep,
            addrs: Vec::new(),
            token: None,
            label: None,
        }],
        dedicated_only: true,
        auto_blind_file_max_mb: 16,
    });

    // Subscribe local observer on custodian for Bob's notification watch so we can inspect
    // the deposited AEAD envelope and decrypt it with Bob's notify_aead_key.
    let bob_watches = bob
        .list_active_domain_notify_watches()
        .expect("bob watches");
    let bob_watch_entry = bob_watches
        .iter()
        .find(|w| w.domain == domain)
        .expect("bob domain watch");
    let observer = custodian
        .subscribe_local_custodian_observer(vec![(
            bob_watch_entry.notify_watch.clone(),
            DropCursorState::Fresh,
            DropSubDeliveryMode::Full,
            false,
        )])
        .await
        .expect("subscribe custodian observer");
    let (mut obs_rx, _obs_ctrl) = observer.into_parts();

    // Prepare apps on Alice's space filesystem.
    let alice_pm = make_workbench_pm(&alice_facade).await;
    let space_backend = SpaceFsBackend::for_space(Arc::clone(&alice_facade), space);
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data").expect("p"),
            FsWritePolicy::DomainEditors,
        )
        .await
        .expect("mkdir data");
    space_backend
        .mkdir_with_policy(
            &FsPath::parse("/data/apps").expect("p"),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");
    space_backend
        .mkdir(&FsPath::parse("/data/chat").expect("p"))
        .await
        .expect("mkdir chat");

    install_test_app(
        &alice_pm,
        &space_backend,
        space,
        "org.example.nonotify",
        &[],
        &[("/data/chat", "rw")],
    )
    .await;
    install_test_app(
        &alice_pm,
        &space_backend,
        space,
        "org.example.ronotify",
        &[KernelContract::NotificationsHint],
        &[("/data/chat", "ro")],
    )
    .await;
    install_test_app(
        &alice_pm,
        &space_backend,
        space,
        "org.example.notify",
        &[KernelContract::NotificationsHint],
        &[("/data/chat", "rw")],
    )
    .await;

    let wb = alice_pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("wb");
    let no_cap_proc = alice_pm
        .spawn_instance(
            wb.pid,
            Some(&space_hex),
            "org.example.nonotify",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn nonotify")
        .0
        .expect("launched");
    let ro_proc = alice_pm
        .spawn_instance(
            wb.pid,
            Some(&space_hex),
            "org.example.ronotify",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn ronotify")
        .0
        .expect("launched");
    let rw_proc = alice_pm
        .spawn_instance(
            wb.pid,
            Some(&space_hex),
            "org.example.notify",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn notify")
        .0
        .expect("launched");

    let bus = Arc::new(ServiceBusState::new());
    let no_cap_conn = bus
        .insert(
            alice_facade.as_ref(),
            no_cap_proc.pid,
            ServiceKind::NotificationsHint,
        )
        .expect("conn");
    let ro_conn = bus
        .insert(
            alice_facade.as_ref(),
            ro_proc.pid,
            ServiceKind::NotificationsHint,
        )
        .expect("conn");
    let rw_conn = bus
        .insert(
            alice_facade.as_ref(),
            rw_proc.pid,
            ServiceKind::NotificationsHint,
        )
        .expect("conn");

    let alice_hex = hex::encode(alice_user.user_id().as_bytes());
    let bob_hex = hex::encode(bob_user.user_id().as_bytes());

    let valid_payload = serde_json::json!({
        "domainId": domain_hex,
        "recipients": [alice_hex, bob_hex, bob_hex],
        "kind": "mention",
        "spaceTitle": "Team Space",
        "channelTitle": "general",
        "senderLabel": "Alice",
        "excerpt": "@bob please review",
        "routeRef": format!("/space/{space_hex}/chat/general")
    });

    // 1. Process without `kernel.notifications.hint@1` capability is rejected.
    let err = handle_notifications_hint_call(
        alice_facade.as_ref(),
        &alice_pm,
        &no_cap_conn,
        "send_hint",
        &valid_payload.to_string(),
    )
    .await
    .expect_err("process without capability must be rejected");
    assert_eq!(err.code, ClientErrorCode::PermissionDenied);

    // 2. Process with only read-only mount on target domain is rejected.
    let err = handle_notifications_hint_call(
        alice_facade.as_ref(),
        &alice_pm,
        &ro_conn,
        "send_hint",
        &valid_payload.to_string(),
    )
    .await
    .expect_err("process without writable domain mount must be rejected");
    assert!(matches!(
        err.code,
        ClientErrorCode::ReadOnly | ClientErrorCode::PermissionDenied
    ));

    // 3. Unsafe routeRef values (scheme, traversal, double slash, colon) are rejected.
    for bad_route in [
        "javascript:alert(1)",
        "https://evil.test/chat",
        "//evil.test/chat",
        "/chat/../secret",
        "/chat:colon",
    ] {
        let mut p = valid_payload.clone();
        p["routeRef"] = Value::String(bad_route.to_owned());
        let err = handle_notifications_hint_call(
            alice_facade.as_ref(),
            &alice_pm,
            &rw_conn,
            "send_hint",
            &p.to_string(),
        )
        .await
        .expect_err("unsafe routeRef must be rejected");
        assert_eq!(err.code, ClientErrorCode::InvalidInput, "route={bad_route}");
    }

    // 4. Batch exceeding 64 recipients is rejected.
    let too_many: Vec<String> = (1u8..=65).map(|i| hex::encode([i; 32])).collect();
    let mut big_payload = valid_payload.clone();
    big_payload["recipients"] = Value::Array(too_many.into_iter().map(Value::String).collect());
    let err = handle_notifications_hint_call(
        alice_facade.as_ref(),
        &alice_pm,
        &rw_conn,
        "send_hint",
        &big_payload.to_string(),
    )
    .await
    .expect_err("batch > 64 recipients must be rejected");
    assert_eq!(err.code, ClientErrorCode::InvalidInput);

    // 5. Non-member recipient is rejected.
    let mut outsider_payload = valid_payload.clone();
    outsider_payload["recipients"] = Value::Array(vec![Value::String(hex::encode([0xEE; 32]))]);
    let err = handle_notifications_hint_call(
        alice_facade.as_ref(),
        &alice_pm,
        &rw_conn,
        "send_hint",
        &outsider_payload.to_string(),
    )
    .await
    .expect_err("non-member recipient must be rejected");
    assert!(matches!(
        err.code,
        ClientErrorCode::PermissionDenied | ClientErrorCode::InvalidInput
    ));

    // 6. Unknown domain is rejected.
    let mut other_dom_payload = valid_payload.clone();
    other_dom_payload["domainId"] = Value::String(hex::encode(
        AccessDomainId::from_bytes([0x99; 32]).as_bytes(),
    ));
    let err = handle_notifications_hint_call(
        alice_facade.as_ref(),
        &alice_pm,
        &rw_conn,
        "send_hint",
        &other_dom_payload.to_string(),
    )
    .await
    .expect_err("unmounted domain must be rejected");
    assert!(matches!(
        err.code,
        ClientErrorCode::PermissionDenied | ClientErrorCode::ReadOnly | ClientErrorCode::NotFound
    ));

    // 7. Valid send_hint skips self, deduplicates Bob, deposits encrypted NotificationHintV1,
    //    and Bob's notify_aead_key decrypts the exact stripped hint!
    let resp = handle_notifications_hint_call(
        alice_facade.as_ref(),
        &alice_pm,
        &rw_conn,
        "send_hint",
        &valid_payload.to_string(),
    )
    .await
    .expect("valid send_hint succeeds");
    let resp_json: Value = serde_json::from_str(&resp.result_json).expect("resp json");
    assert_eq!(resp_json["sentCount"], 1);
    assert_eq!(resp_json["skippedSelf"], true);

    let obs_event = tokio::time::timeout(std::time::Duration::from_secs(3), obs_rx.recv())
        .await
        .expect("observer timeout")
        .expect("observer event");
    let envelope = obs_event.envelope.expect("full ciphertext envelope");
    let aad =
        BlindCipherEnvelopeV1::aead_aad(envelope.mailbox_id, envelope.write_vk, envelope.read_vk);
    let decrypted = decrypt_stripped_notify_hint(
        bob_watch_entry.notify_aead_key.expose_secret(),
        &aad,
        envelope.ciphertext.nonce().as_bytes(),
        envelope.ciphertext.ciphertext(),
    )
    .expect("Bob's notify_aead_key decrypts deposited NotificationHintV1");
    assert_eq!(decrypted.kind(), HintKind::Mention);
    assert_eq!(decrypted.space_title(), "Team Space");
    assert_eq!(decrypted.channel_title(), Some("general"));
    assert_eq!(decrypted.sender_label(), "Alice");
    assert_eq!(decrypted.excerpt(), "@bob please review");
    assert_eq!(
        decrypted.route_ref(),
        Some(format!("/space/{space_hex}/chat/general").as_str())
    );
    assert_ne!(*decrypted.hint_id(), [0u8; 16]);

    // 8. Viewer user (Carol) lacks write permission in the domain.
    let carol_facade: Arc<dyn FabricDataPlane> = Arc::clone(&carol) as Arc<dyn FabricDataPlane>;
    let carol_members = carol_facade
        .domain_members(domain)
        .await
        .expect("carol members");
    let carol_entry = carol_members
        .iter()
        .find(|(uid, _)| *uid == carol_user.user_id())
        .expect("carol member");
    assert!(
        !carol_entry.1.can_edit(),
        "Carol must be a non-editor Viewer in the domain"
    );

    // 9. Cryptographic barrier (`!info.crypto_ready`): even an active Editor holding a live
    //    writable mount MUST be rejected with PermissionDenied if the domain rotates to a newer
    //    phase whose secret has not been received locally.
    bob.sync_with_peer(alice_ep, domain)
        .await
        .expect("sync space files to bob");
    let bob_facade: Arc<dyn FabricDataPlane> = Arc::clone(&bob) as Arc<dyn FabricDataPlane>;
    let bob_pm = make_workbench_pm(&bob_facade).await;
    bob_pm
        .install_from_source(
            Some(space),
            "/data/apps/org.example.notify",
            vec![
                "fs:mount:rw:/data/chat".to_owned(),
                GrantedCapability::kernel_srv(KernelContract::NotificationsHint).to_key(),
            ],
            vec![],
            1_000,
        )
        .await
        .expect("bob install notify app");
    let bob_wb = bob_pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("bob wb");
    let bob_rw_proc = bob_pm
        .spawn_instance(
            bob_wb.pid,
            Some(&space_hex),
            "org.example.notify",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn bob notify")
        .0
        .expect("bob launched");
    let bob_rw_conn = bus
        .insert(
            bob_facade.as_ref(),
            bob_rw_proc.pid,
            ServiceKind::NotificationsHint,
        )
        .expect("bob conn");

    // Stop background sync handlers so rotating phase on Alice does not push the new wrapped
    // phase secret to Bob before we apply only the DomainControlRecord.
    for t in a_tasks
        .into_iter()
        .chain(b_tasks)
        .chain(k_tasks)
        .chain(c_tasks)
    {
        t.abort();
    }

    let _ = alice
        .apply_domain_control(domain, node_substrate::DomainControlOp::RotatePhase)
        .await
        .expect("alice rotate phase");
    let rotated_dom = alice
        .local_node()
        .domain_state(domain)
        .expect("rotated dom state")
        .expect("rotated dom exists");
    let latest_dc = (*rotated_dom
        .control_records_topo()
        .last()
        .expect("latest domain control record"))
    .clone();
    bob.local_node()
        .apply_domain_control(latest_dc)
        .await
        .expect("apply rotated domain control on bob without phase secret");

    let bob_info = bob_facade
        .domain_info(domain)
        .await
        .expect("bob domain_info")
        .expect("bob domain exists");
    assert!(
        bob_info.local_role.is_some_and(peer_fabric::Role::can_edit),
        "Bob must still be an Editor after phase rotation"
    );
    assert!(
        !bob_info.crypto_ready,
        "Bob must have crypto_ready=false before receiving rotated phase secret"
    );
    let barrier_payload = serde_json::json!({
        "domainId": domain_hex,
        "recipients": [alice_hex],
        "kind": "mention",
        "spaceTitle": "Team Space",
        "channelTitle": "general",
        "senderLabel": "Bob",
        "excerpt": "blocked by crypto_ready barrier",
        "routeRef": format!("/space/{space_hex}/chat/general")
    });
    let barrier_err = handle_notifications_hint_call(
        bob_facade.as_ref(),
        &bob_pm,
        &bob_rw_conn,
        "send_hint",
        &barrier_payload.to_string(),
    )
    .await
    .expect_err("send_hint MUST fail closed when !info.crypto_ready");
    assert_eq!(barrier_err.code, ClientErrorCode::PermissionDenied);
}
