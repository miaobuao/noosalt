#![cfg(all(test, not(target_arch = "wasm32")))]

use std::sync::Arc;

use peer_fabric::{
    EphemeralMessage, EphemeralPayload, EphemeralTarget, FabricDataPlane, FabricEvent,
    GrantableRole,
};
use serde_json::{Map, Value};

use super::domains_builtin::handle_domains_call;
use super::pubsub_builtin::handle_pubsub_call;
use super::wire::*;
use super::*;
use crate::runtime_services::error::ClientErrorCode;
use crate::runtime_services::instances::LaunchOrigin;
use crate::runtime_services::manifest::{
    CAP_SRV_CONNECT, CAP_VFS_MOUNT, CONTRACT_SURFACE_WM, GrantedCapability, KernelContract,
};
use crate::runtime_services::model::{
    InboundHandleScopeKind, PermissionTargetInput, ServiceEndpointKind, ServiceFrameInput,
    ServiceHandleAttachmentInput, ServiceTargetInput,
};
use crate::runtime_services::process::ProcessManager;
use crate::runtime_services::streaming::StreamingSessionRegistry;
const PKG_WORKBENCH: &str = "sys.workbench";
use crate::runtime_services::process::TargetKind;
use crate::runtime_services::sys_tree::SysTree;
use crate::vfs::SpaceVfsBackend;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
};
use peer_fabric::{DeviceRef, FabricNode, PeerCaps, ProtocolFlags, StorageClass};
use space_vfs::{MemoryBackend, VfsBackend, VfsWritePolicy};
use std::num::NonZeroU32;

/// A5: Watch-only PIDs (`CAP_PUBSUB_WATCH` without `CAP_PUBSUB_EPHEMERAL`) MUST be rejected on
/// `pubsub.subscribe` and NEVER receive `EphemeralReceived`. Domain-wide unbound subscriptions
/// with `CAP_PUBSUB_EPHEMERAL` MUST receive domain-wide `Presence` (`object: None`) ONLY and
/// NEVER `EditDelta` or object-bound payloads; object-bound subscriptions MUST stop receiving
/// immediately once the mount is revoked (epoch bumps).
const TEST_ICON_WEBP: &[u8] = &[
    82, 73, 70, 70, 30, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 17, 0, 0, 0, 47, 1, 64, 0, 0, 7,
    208, 162, 198, 84, 186, 255, 129, 136, 232, 127, 0, 0,
];

#[tokio::test]
async fn a5_ephemeral_subscribe_and_dispatch_enforce_capability_and_object_binding() {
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
        .create_space(
            space.default_domain(),
            "PubSub Space",
            "/space",
            BTreeMap::new(),
            [9; 32],
        )
        .await
        .expect("create space");

    let sys_mem = Arc::new(MemoryBackend::new());
    sys_mem
        .mkdir(&VfsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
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
        .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir assets");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("workbench icon");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
            b"<html>workbench</html>",
        )
        .await
        .expect("workbench html");
    let pm = Arc::new(ProcessManager::with_sys_tree(
        Arc::clone(&facade),
        Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
    ));

    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceVfsBackend::for_space(Arc::clone(&facade), space);
    space_backend
        .mkdir_with_policy(
            &VfsPath::parse("/data/apps").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");
    space_backend
        .mkdir(&VfsPath::parse("/data/docs").expect("p"))
        .await
        .expect("mkdir docs");
    space_backend
        .write(&VfsPath::parse("/data/docs/note.md").expect("p"), b"hello")
        .await
        .expect("write note");
    let note_ref = space_backend
        .resolve_object_ref(&VfsPath::parse("/data/docs/note.md").expect("p"))
        .await
        .expect("resolve note");

    for (app_id, contracts) in [
        ("org.example.watchonly", vec![KernelContract::PubsubWatch]),
        (
            "org.example.ephemeral",
            vec![KernelContract::PubsubEphemeral],
        ),
    ] {
        let root = VfsPath::parse(&format!("/data/apps/{app_id}")).expect("p");
        space_backend
            .mkdir_with_policy(&root, VfsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir app");
        space_backend
            .mkdir_with_policy(
                &root.join_segment("assets").expect("p"),
                VfsWritePolicy::ManagersOnly,
            )
            .await
            .expect("mkdir assets");
        space_backend
            .write(
                &VfsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("p"),
                TEST_ICON_WEBP,
            )
            .await
            .expect("write icon");
        let mut cap_specs: Vec<serde_json::Value> = contracts
            .iter()
            .map(|c| serde_json::json!({ "id": CAP_SRV_CONNECT, "arguments": { "contracts": [c.as_str()] } }))
            .collect();
        cap_specs.push(serde_json::json!({
            "id": CAP_VFS_MOUNT,
            "arguments": {
                "path": "/data/docs",
                "mode": "ro"
            },
            "reason": { "en": "Read docs" }
        }));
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
        let mut approved_caps: Vec<String> = contracts
            .into_iter()
            .map(|c| GrantedCapability::kernel_srv(c).to_key())
            .collect();
        approved_caps.push("vfs:mount:ro:/data/docs".to_owned());
        pm.install_from_source(Some(space), app_id, approved_caps, vec![], 1_000)
            .await
            .expect("install app");
    }

    let workbench = pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("workbench");
    let (watch_proc, _) = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.watchonly",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("watch proc");
    let watch_proc = watch_proc.expect("watch proc launched");
    let (eph_proc, _) = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            "org.example.ephemeral",
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("ephemeral proc");
    let eph_proc = eph_proc.expect("ephemeral proc launched");

    let bus = Arc::new(ServiceBusState::new());
    let watch_conn = bus
        .insert(
            facade.as_ref(),
            watch_proc.pid,
            space,
            "org.example.watchonly".to_owned(),
            ServiceKind::Pubsub,
        )
        .expect("watch conn");
    let eph_conn = bus
        .insert(
            facade.as_ref(),
            eph_proc.pid,
            space,
            "org.example.ephemeral".to_owned(),
            ServiceKind::Pubsub,
        )
        .expect("eph conn");

    // 1. Watch-only PID calling `subscribe` MUST be rejected with PermissionDenied!
    let sub_json = serde_json::json!({ "channel": "collab", "domainHex": space_hex }).to_string();
    let err = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &watch_conn,
        "subscribe",
        &sub_json,
        None,
    )
    .await
    .expect_err("watch-only PID must not subscribe to ephemeral channel");
    assert_eq!(err.code, ClientErrorCode::PermissionDenied);

    // 2. Ephemeral PID subscribes domain-wide (no `path`).
    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &eph_conn,
        "subscribe",
        &sub_json,
        None,
    )
    .await
    .expect("domain-wide subscribe");

    let author = DeviceRef {
        user: user.user_id(),
        device: device.device_id(),
    };
    let presence_domain_wide = FabricEvent::EphemeralReceived(EphemeralMessage {
        domain: space.default_domain(),
        channel: EphemeralChannel::new("collab").expect("channel"),
        target: EphemeralTarget::Presence { object: None },
        author,
        payload: EphemeralPayload::new(b"online".to_vec()).expect("payload"),
    });
    let edit_delta_object = FabricEvent::EphemeralReceived(EphemeralMessage {
        domain: space.default_domain(),
        channel: EphemeralChannel::new("collab").expect("channel"),
        target: EphemeralTarget::EditDelta {
            object: note_ref.object,
        },
        author,
        payload: EphemeralPayload::new(b"secret-delta".to_vec()).expect("payload"),
    });
    let presence_object_scoped = FabricEvent::EphemeralReceived(EphemeralMessage {
        domain: space.default_domain(),
        channel: EphemeralChannel::new("collab").expect("channel"),
        target: EphemeralTarget::Presence {
            object: Some(note_ref.object),
        },
        author,
        payload: EphemeralPayload::new(b"cursor-in-secret-doc".to_vec()).expect("payload"),
    });

    // Domain-wide unbound sub receives domain-wide Presence ONLY!
    let ev_presence = bus.dispatch_fabric_event(&presence_domain_wide, &pm);
    assert_eq!(ev_presence.len(), 1);
    assert_eq!(ev_presence[0].pid, eph_proc.pid);

    // Domain-wide unbound sub receives ZERO EditDelta or object-scoped Presence!
    assert!(
        bus.dispatch_fabric_event(&edit_delta_object, &pm)
            .is_empty(),
        "unbound subscription must NEVER receive EditDelta"
    );
    assert!(
        bus.dispatch_fabric_event(&presence_object_scoped, &pm)
            .is_empty(),
        "unbound subscription must NEVER receive object-scoped payload"
    );

    // 3. Now subscribe with an explicit readable path `/spaces/<hex>/data/docs/note.md` -> receives EditDelta!
    let note_vfs_path = format!("/spaces/{space_hex}/data/docs/note.md");
    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &eph_conn,
        "subscribe",
        &serde_json::json!({ "channel": "collab", "path": note_vfs_path }).to_string(),
        None,
    )
    .await
    .expect("object-bound subscribe");

    let ev_bound = bus.dispatch_fabric_event(&edit_delta_object, &pm);
    assert_eq!(ev_bound.len(), 1);
    assert_eq!(
        ev_bound[0].binary_payload.as_deref(),
        Some(b"secret-delta".as_slice())
    );

    // 4. Revoke `/data/docs` mount capability -> mount revocation epoch bumps -> EditDelta immediately stops!
    pm.permissions_revoke_self(
        eph_proc.pid,
        &crate::runtime_services::model::PermissionTargetInput::Capability {
            key: "vfs:mount:ro:/data/docs".to_owned(),
        },
    )
    .await
    .expect("revoke mount capability");
    assert!(
        bus.dispatch_fabric_event(&edit_delta_object, &pm)
            .is_empty(),
        "revoking mount must immediately halt object-bound ephemeral delivery"
    );
}

#[tokio::test]
async fn edit_delta_enforces_object_path_write_policy_and_prune_refreshes_epoch() {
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
        .create_space(
            space.default_domain(),
            "EditDeltaPolicy",
            "/space",
            BTreeMap::new(),
            [19; 32],
        )
        .await
        .expect("create space");

    let sys_mem = Arc::new(MemoryBackend::new());
    sys_mem
        .mkdir(&VfsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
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
        .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir assets");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("workbench icon");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
            b"<html>workbench</html>",
        )
        .await
        .expect("workbench html");
    let pm = Arc::new(ProcessManager::with_sys_tree(
        Arc::clone(&facade),
        Arc::new(SysTree::new(sys_mem, BTreeMap::new())),
    ));

    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceVfsBackend::for_space(Arc::clone(&facade), space);
    space_backend
        .mkdir_with_policy(
            &VfsPath::parse("/data/apps").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");
    space_backend
        .mkdir(&VfsPath::parse("/data/docs").expect("p"))
        .await
        .expect("mkdir docs");
    space_backend
        .mkdir(&VfsPath::parse("/data/extra").expect("p"))
        .await
        .expect("mkdir extra");
    space_backend
        .write(&VfsPath::parse("/data/docs/note.md").expect("p"), b"hello")
        .await
        .expect("write note");
    let note_ref = space_backend
        .resolve_object_ref(&VfsPath::parse("/data/docs/note.md").expect("p"))
        .await
        .expect("resolve note");

    let app_id = "org.example.ephem";
    let manifest = serde_json::json!({
        "name": app_id,
        "version": "1.0.0",
        "spaceApp": {
            "schemaVersion": 1,
            "displayName": { "en": "EphemPolicy" },
            "icon": "assets/icon.webp",
            "entry": "index.html",
            "capabilities": [
                { "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PubsubEphemeral.as_str()] } },
                { "id": CAP_VFS_MOUNT, "arguments": { "path": "/data/docs", "mode": "rw" }, "reason": { "en": "Edit docs" } },
                { "id": CAP_VFS_MOUNT, "arguments": { "path": "/data/extra", "mode": "rw" }, "reason": { "en": "Edit extra" } }
            ]
        }
    });
    let app_dir = VfsPath::parse(&format!("/data/apps/{app_id}")).expect("p");
    space_backend
        .mkdir_with_policy(&app_dir, VfsWritePolicy::ManagersOnly)
        .await
        .expect("mkdir app");
    space_backend
        .mkdir_with_policy(
            &app_dir.join_segment("assets").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir assets");
    space_backend
        .write(
            &VfsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("write icon");
    space_backend
        .write(
            &app_dir.join_segment("package.json").expect("p"),
            manifest.to_string().as_bytes(),
        )
        .await
        .expect("write manifest");
    space_backend
        .write(
            &app_dir.join_segment("index.html").expect("p"),
            b"<html></html>",
        )
        .await
        .expect("write html");

    let workbench = pm
        .spawn_workbench(TargetKind::SessionGraphical)
        .await
        .expect("workbench");
    pm.install_from_source(
        Some(space),
        app_id,
        vec![
            GrantedCapability::kernel_srv(KernelContract::PubsubEphemeral).to_key(),
            "vfs:mount:rw:/data/docs".to_owned(),
            "vfs:mount:rw:/data/extra".to_owned(),
        ],
        vec![],
        1_000,
    )
    .await
    .expect("install app");
    let (proc_launched, _) = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            app_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn app");
    let proc_launched = proc_launched.expect("app launched");

    let bus = Arc::new(ServiceBusState::new());
    let conn = bus
        .insert(
            facade.as_ref(),
            proc_launched.pid,
            space,
            app_id.to_owned(),
            ServiceKind::Pubsub,
        )
        .expect("conn");

    // 1. Unbound EditDelta publish (no `path`) MUST be rejected!
    let err = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "publish",
        &serde_json::json!({ "channel": "collab", "class": "EditDelta", "domainHex": space_hex })
            .to_string(),
        Some(b"delta".to_vec()),
    )
    .await
    .expect_err("unbound EditDelta publish must be rejected");
    assert_eq!(err.code, ClientErrorCode::PermissionDenied);

    // 2. Object-bound EditDelta publish on writable /spaces/<hex>/data/docs/note.md succeeds.
    let note_vfs_path = format!("/spaces/{space_hex}/data/docs/note.md");
    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "publish",
        &serde_json::json!({ "channel": "collab", "class": "EditDelta", "path": note_vfs_path })
            .to_string(),
        Some(b"delta".to_vec()),
    )
    .await
    .expect("bound EditDelta publish on writable object succeeds");

    // 3. Subscribe to `/spaces/<hex>/data/docs/note.md`, revoke UNRELATED mount `/data/extra` (bumps revocation epoch),
    //    call `prune_for_pid`, and verify `/data/docs/note.md` subscription survives with refreshed epoch!
    handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &conn,
        "subscribe",
        &serde_json::json!({ "channel": "collab", "path": note_vfs_path }).to_string(),
        None,
    )
    .await
    .expect("subscribe note");

    pm.permissions_revoke_self(
        proc_launched.pid,
        &crate::runtime_services::model::PermissionTargetInput::Capability {
            key: "vfs:mount:rw:/data/extra".to_owned(),
        },
    )
    .await
    .expect("revoke unrelated /data/extra mount");
    bus.prune_for_pid(proc_launched.pid, &pm);

    let edit_ev = FabricEvent::EphemeralReceived(EphemeralMessage {
        domain: space.default_domain(),
        channel: EphemeralChannel::new("collab").expect("channel"),
        target: EphemeralTarget::EditDelta {
            object: note_ref.object,
        },
        author: DeviceRef {
            user: user.user_id(),
            device: device.device_id(),
        },
        payload: EphemeralPayload::new(b"still-alive".to_vec()).expect("payload"),
    });
    let delivered = bus.dispatch_fabric_event(&edit_ev, &pm);
    assert_eq!(
        delivered.len(),
        1,
        "prune_for_pid must refresh mount_revocation_epoch for still-valid bindings"
    );
    assert_eq!(
        delivered[0].binary_payload.as_deref(),
        Some(b"still-alive".as_slice())
    );

    // 4. Revoke `/data/docs` too (now ZERO parent mounts remain) ->
    //    explicit `pubsub.watch({ includeParent: true })` MUST be rejected with PermissionDenied,
    //    default `watch({})` sets `includeParent: false`, and parent RecordAccepted is NOT delivered!
    pm.permissions_revoke_self(
        proc_launched.pid,
        &crate::runtime_services::model::PermissionTargetInput::Capability {
            key: "vfs:mount:rw:/data/docs".to_owned(),
        },
    )
    .await
    .expect("revoke /data/docs mount");

    let app_watch_id = "org.example.watchnomount";
    let watch_root = VfsPath::parse(&format!("/data/apps/{app_watch_id}")).expect("p");
    space_backend
        .mkdir_with_policy(&watch_root, VfsWritePolicy::ManagersOnly)
        .await
        .expect("mkdir watch app");
    space_backend
        .mkdir_with_policy(
            &watch_root.join_segment("assets").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir watch assets");
    space_backend
        .write(
            &VfsPath::parse(&format!("/data/apps/{app_watch_id}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("write icon");
    space_backend
        .write(
            &watch_root.join_segment("package.json").expect("p"),
            serde_json::json!({
                "name": app_watch_id,
                "version": "1.0.0",
                "spaceApp": {
                    "schemaVersion": 1,
                    "displayName": { "en": "WatchNoMount" },
                    "icon": "assets/icon.webp",
                    "entry": "index.html",
                    "capabilities": [{ "id": CAP_SRV_CONNECT, "arguments": { "contracts": [KernelContract::PubsubWatch.as_str()] } }]
                }
            })
            .to_string()
            .as_bytes(),
        )
        .await
        .expect("write manifest");
    space_backend
        .write(
            &watch_root.join_segment("index.html").expect("p"),
            b"<html></html>",
        )
        .await
        .expect("write html");
    pm.install_from_source(
        Some(space),
        app_watch_id,
        vec![GrantedCapability::kernel_srv(KernelContract::PubsubWatch).to_key()],
        vec![],
        2_000,
    )
    .await
    .expect("install watchnomount");
    let (watch_launched, _) = pm
        .spawn_instance(
            workbench.pid,
            Some(&space_hex),
            app_watch_id,
            LaunchOrigin::Launcher,
            None,
            None,
            None,
        )
        .await
        .expect("spawn watchnomount");
    let watch_launched = watch_launched.expect("watchnomount launched");
    let watch_conn = bus
        .insert(
            facade.as_ref(),
            watch_launched.pid,
            space,
            app_watch_id.to_owned(),
            ServiceKind::Pubsub,
        )
        .expect("watch_conn");

    let watch_err = handle_pubsub_call(
        facade.as_ref(),
        &pm,
        &bus,
        &watch_conn,
        "watch",
        r#"{"includeParent":true}"#,
        None,
    )
    .await
    .expect_err("watch(includeParent: true) without parent space mount must fail");
    assert_eq!(watch_err.code, ClientErrorCode::PermissionDenied);

    let default_watch =
        handle_pubsub_call(facade.as_ref(), &pm, &bus, &watch_conn, "watch", "{}", None)
            .await
            .expect("default watch without includeParent succeeds with includeParent=false");
    let parsed_resp: Value = serde_json::from_str(&default_watch.result_json).expect("json");
    assert_eq!(parsed_resp["includeParent"], Value::Bool(false));

    let parent_rec_ev = FabricEvent::RecordAccepted {
        domain: space.default_domain(),
        object: note_ref.object,
        record_id: peer_fabric::RecordId::from_bytes([0xEE; 32]),
    };
    assert!(
        bus.dispatch_fabric_event(&parent_rec_ev, &pm).is_empty(),
        "PID without parent mounts must NOT receive parent Space RecordAccepted events"
    );

    let _ = (endpoint, &local, &fabric);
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
        CAP_SRV_CONNECT, CAP_VFS_MOUNT, CONTRACT_SURFACE_WM, GrantedCapability, KernelContract,
    };
    const PKG_WORKBENCH: &str = "sys.workbench";
    use crate::runtime_services::process::TargetKind;
    use crate::runtime_services::sys_tree::SysTree;
    use crate::vfs::SpaceVfsBackend;
    use space_vfs::{MemoryBackend, VfsBackend, VfsWritePolicy};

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
        "DomainsTest",
        "/space",
        BTreeMap::from([(bob, GrantableRole::Editor)]),
        [92; 32],
    )
    .await
    .expect("create space");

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
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
        TEST_ICON_WEBP,
    )
    .await
    .expect("icon");
    mem.write(
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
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
        &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
        b"<html>workbench</html>",
    )
    .await
    .expect("workbench html");

    let pm = Arc::new(ProcessManager::with_sys_tree(
        Arc::clone(&facade),
        Arc::new(SysTree::new(mem, BTreeMap::new())),
    ));
    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceVfsBackend::for_space(Arc::clone(&facade), space);
    space_backend
        .mkdir_with_policy(
            &VfsPath::parse("/data/apps").expect("p"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir apps");

    async fn install_domain_app(
        backend: &SpaceVfsBackend,
        pm: &ProcessManager,
        space: SpaceId,
        app_id: &str,
        contracts: &[KernelContract],
    ) {
        let root = VfsPath::parse(&format!("/data/apps/{app_id}")).expect("p");
        backend
            .mkdir_with_policy(&root, VfsWritePolicy::ManagersOnly)
            .await
            .expect("mkdir app");
        backend
            .mkdir_with_policy(
                &root.join_segment("assets").expect("p"),
                VfsWritePolicy::ManagersOnly,
            )
            .await
            .expect("mkdir assets");
        backend
            .write(
                &VfsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("p"),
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
            "id": CAP_VFS_MOUNT,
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
        approved_caps.push("vfs:mount:ro:/data".to_owned());
        pm.install_from_source(Some(space), app_id, approved_caps, vec![], 1_000)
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
        .insert(
            facade.as_ref(),
            manage_only.pid,
            space,
            "org.example.manageonly".to_owned(),
            ServiceKind::Domains,
        )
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
        .insert(
            facade.as_ref(),
            alpha.pid,
            space,
            "org.example.appalpha".to_owned(),
            ServiceKind::Domains,
        )
        .expect("conn_alpha");
    let conn_beta = bus
        .insert(
            facade.as_ref(),
            beta.pid,
            space,
            "org.example.appbeta".to_owned(),
            ServiceKind::Domains,
        )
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
    space_backend: &SpaceVfsBackend,
    space: SpaceId,
    app_id: &str,
    manifest: Value,
    extra_files: &[(&str, &[u8])],
    approved_caps: Vec<String>,
) {
    let app_dir = VfsPath::parse(&format!("/data/apps/{app_id}")).expect("app dir");
    space_backend
        .mkdir_with_policy(&app_dir, VfsWritePolicy::ManagersOnly)
        .await
        .expect("mkdir app");
    space_backend
        .mkdir_with_policy(
            &app_dir.join_segment("assets").expect("assets"),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("mkdir assets");
    space_backend
        .write(
            &VfsPath::parse(&format!("/data/apps/{app_id}/assets/icon.webp")).expect("icon"),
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
        let p = VfsPath::parse(&format!("/data/apps/{app_id}/{rel}")).expect("file path");
        space_backend.write(&p, bytes).await.expect("write file");
    }
    pm.install_from_source(Some(space), app_id, approved_caps, vec![], 1_000)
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
    SpaceVfsBackend,
    SpaceVfsBackend,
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
            "Home",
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
            "Space A",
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
            "Space B",
            "/space_b",
            BTreeMap::new(),
            [47u8; 32],
        )
        .await
        .expect("space_b");

    let sys_mem = Arc::new(MemoryBackend::new());
    sys_mem
        .mkdir(&VfsPath::parse("/apps").expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}")).expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .mkdir(&VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets")).expect("p"))
        .await
        .expect("mkdir");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/assets/icon.webp")).expect("p"),
            TEST_ICON_WEBP,
        )
        .await
        .expect("icon");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/index.html")).expect("p"),
            b"<html>wb</html>",
        )
        .await
        .expect("html");
    sys_mem
        .write(
            &VfsPath::parse(&format!("/apps/{PKG_WORKBENCH}/package.json")).expect("p"),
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
    let sb_a = SpaceVfsBackend::for_space(Arc::clone(&facade), space_a);
    let sb_b = SpaceVfsBackend::for_space(Arc::clone(&facade), space_b);
    sb_a.mkdir_with_policy(
        &VfsPath::parse("/data/apps").expect("p"),
        VfsWritePolicy::ManagersOnly,
    )
    .await
    .expect("mkdir apps a");
    sb_b.mkdir_with_policy(
        &VfsPath::parse("/data/apps").expect("p"),
        VfsWritePolicy::ManagersOnly,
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
    let secret_vfs_path = format!("/spaces/{space_a_hex}/data/secret.bin");
    let thumb_vfs_path = format!("/spaces/{space_a_hex}/data/.config/ocr/thumb.txt");

    sb_a.write(
        &VfsPath::parse("/data/secret.bin").expect("p"),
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
                        { "id": CAP_VFS_MOUNT, "arguments": { "path": "/data/.config/ocr", "mode": "rw" }, "reason": { "en": "Store OCR output" } }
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
        vec!["vfs:mount:rw:/data/.config/ocr".to_owned()],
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
                { "id": CAP_VFS_MOUNT, "arguments": { "path": "/data", "mode": "ro" }, "reason": { "en": "Read files" } },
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
            "vfs:mount:ro:/data".to_owned(),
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
        .write(
            &VfsPath::parse(&thumb_vfs_path).expect("p"),
            b"ocr-thumb-ok",
        )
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
                path: secret_vfs_path.clone(),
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
        .read(&VfsPath::parse(&mounted_path).expect("p"))
        .await
        .expect("provider reads transferred handle");
    assert_eq!(read_bytes, b"super-secret-zero-copy-payload");
    assert!(
        prov_proc
            .namespace
            .write(&VfsPath::parse(&mounted_path).expect("p"), b"tamper")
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
                path: thumb_vfs_path.clone(),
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
            .read(&VfsPath::parse(&mounted_path).expect("p"))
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
        .read(&VfsPath::parse(&out_handle_path).expect("p"))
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
                path: secret_vfs_path.clone(),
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
            .read(&VfsPath::parse(&c2_path).expect("p"))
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
                path: secret_vfs_path,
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
            .read(&VfsPath::parse(&c3_path).expect("p"))
            .await
            .is_ok(),
        "Connection-scoped handle MUST stay mounted until disconnect"
    );
    bus.disconnect_with_pm(Some(&pm), caller_pid, &conn.connection_id)
        .expect("disconnect");
    assert!(
        prov_proc
            .namespace
            .read(&VfsPath::parse(&c3_path).expect("p"))
            .await
            .is_err(),
        "Connection-scoped handle MUST unmount on disconnect"
    );
    assert_eq!(
        caller_proc
            .namespace
            .read(&VfsPath::parse(&out_handle_path).expect("p"))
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
