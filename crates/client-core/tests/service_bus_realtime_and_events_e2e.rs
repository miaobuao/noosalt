#![cfg(not(target_arch = "wasm32"))]

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use client_core::host;
use client_core::{
    AppMountSpec, ClientErrorCode, MemberRole, PackageAvailabilityKind, ServiceEvent, SpaceInfo,
    TargetKindInfo, VfsWritePolicy,
};
use serde_json::{Value, json};
use space_apps::{CAP_EVENT_BUS, CAP_REALTIME, CAP_SERVICE_BACKGROUND, PKG_APP_STORE, PKG_FILES};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "client-core-rt-ev-e2e-{}-{tag}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn poll_until<T, F, Fut>(
    timeout: Duration,
    mut probe: F,
    mut nudge: impl FnMut() -> std::pin::Pin<Box<dyn Future<Output = ()>>>,
) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(val) = probe().await {
            return val;
        }
        nudge().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!("condition timed out after {timeout:?}");
}

#[test]
fn service_bus_realtime_enforces_mounts_and_delivers_deltas_and_presence() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("rt");
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();

        let a_init = host::init_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key.clone()),
            Some(root.0.join("alice.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init alice");
        let b_init = host::init_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key.clone()),
            Some(root.0.join("bob.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init bob");

        let alice = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key),
            None,
            true,
        )
        .await
        .expect("open alice");
        let bob = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            None,
            true,
        )
        .await
        .expect("open bob");

        let space = host::create_space(alice, "Realtime Space".to_owned())
            .await
            .expect("create space");

        let invite = host::create_space_invitation(
            alice,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(b_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("create invite");
        host::claim_invitation(bob, invite.bundle_hex)
            .await
            .expect("claim invite");

        let bob_space: SpaceInfo = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_spaces(bob)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|s| s.space_hex == space.space_hex && s.crypto_ready)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        let alice_desk = host::proc_spawn_desktop(
            alice,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn alice desktop");
        let bob_desk = host::proc_spawn_desktop(
            bob,
            bob_space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn bob desktop");

        let alice_files = host::proc_spawn_app(alice, alice_desk.pid, PKG_FILES.to_owned(), None)
            .await
            .expect("spawn alice files");
        let alice_store =
            host::proc_spawn_app(alice, alice_desk.pid, PKG_APP_STORE.to_owned(), None)
                .await
                .expect("spawn alice app-store");
        let bob_store = host::proc_spawn_app(bob, bob_desk.pid, PKG_APP_STORE.to_owned(), None)
            .await
            .expect("spawn bob app-store");

        host::vfs_mkdir(alice, alice_files.pid, "/space/docs".to_owned(), None)
            .await
            .expect("mkdir docs");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/docs/collab.txt".to_owned(),
            b"initial".to_vec(),
        )
        .await
        .expect("write collab.txt");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/docs/collab2.txt".to_owned(),
            b"second".to_vec(),
        )
        .await
        .expect("write collab2.txt");

        host::vfs_mkdir(
            alice,
            alice_files.pid,
            "/space/apps".to_owned(),
            Some(VfsWritePolicy::ManagersOnly),
        )
        .await
        .expect("mkdir apps");
        host::vfs_mkdir(
            alice,
            alice_files.pid,
            "/space/apps/u.test.rt-collab".to_owned(),
            None,
        )
        .await
        .expect("mkdir rt-collab");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/apps/u.test.rt-collab/manifest.json".to_owned(),
            json!({
                "schema_version": 1,
                "id": "u.test.rt-collab",
                "name": "Realtime Collab",
                "version": "1",
                "entry": "index.html",
                "capabilities": [CAP_REALTIME],
                "requested_mounts": [{
                    "mount_point": "/docs",
                    "space_subpath": "/docs",
                    "writable": true
                }]
            })
            .to_string()
            .into_bytes(),
        )
        .await
        .expect("write rt-collab manifest");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/apps/u.test.rt-collab/index.html".to_owned(),
            b"<h1>RT Collab</h1>".to_vec(),
        )
        .await
        .expect("write rt-collab index");

        host::vfs_mkdir(
            alice,
            alice_files.pid,
            "/space/apps/u.test.rt-viewer".to_owned(),
            None,
        )
        .await
        .expect("mkdir rt-viewer");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/apps/u.test.rt-viewer/manifest.json".to_owned(),
            json!({
                "schema_version": 1,
                "id": "u.test.rt-viewer",
                "name": "Realtime Viewer",
                "version": "1",
                "entry": "index.html",
                "capabilities": [CAP_REALTIME],
                "requested_mounts": [{
                    "mount_point": "/docs",
                    "space_subpath": "/docs",
                    "writable": false
                }]
            })
            .to_string()
            .into_bytes(),
        )
        .await
        .expect("write rt-viewer manifest");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/apps/u.test.rt-viewer/index.html".to_owned(),
            b"<h1>RT Viewer</h1>".to_vec(),
        )
        .await
        .expect("write rt-viewer index");

        let rw_mounts = vec![AppMountSpec {
            mount_point: "/docs".to_owned(),
            space_subpath: "/docs".to_owned(),
            writable: true,
        }];
        let ro_mounts = vec![AppMountSpec {
            mount_point: "/docs".to_owned(),
            space_subpath: "/docs".to_owned(),
            writable: false,
        }];

        host::pkg_install_or_update(
            alice,
            alice_store.pid,
            None,
            "u.test.rt-collab".to_owned(),
            rw_mounts.clone(),
            vec![CAP_REALTIME.to_owned()],
            PackageAvailabilityKind::SpaceScoped,
            10_000,
        )
        .await
        .expect("alice install rt-collab");

        poll_until(
            Duration::from_secs(15),
            || async {
                let c1 = host::pkg_inspect_catalog(
                    bob,
                    bob_store.pid,
                    None,
                    "u.test.rt-collab".to_owned(),
                )
                .await
                .ok()?;
                let c2 = host::pkg_inspect_catalog(
                    bob,
                    bob_store.pid,
                    None,
                    "u.test.rt-viewer".to_owned(),
                )
                .await
                .ok()?;
                Some((c1, c2))
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        host::pkg_install_or_update(
            bob,
            bob_store.pid,
            None,
            "u.test.rt-collab".to_owned(),
            rw_mounts,
            vec![CAP_REALTIME.to_owned()],
            PackageAvailabilityKind::SpaceScoped,
            11_000,
        )
        .await
        .expect("bob install rt-collab");
        host::pkg_install_or_update(
            bob,
            bob_store.pid,
            None,
            "u.test.rt-viewer".to_owned(),
            ro_mounts,
            vec![CAP_REALTIME.to_owned()],
            PackageAvailabilityKind::SpaceScoped,
            12_000,
        )
        .await
        .expect("bob install rt-viewer");

        // Capability check: PKG_FILES lacks CAP_REALTIME.
        let denied = host::srv_connect(
            alice,
            alice_files.pid,
            CAP_REALTIME.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(denied.code, ClientErrorCode::PermissionDenied);

        let alice_collab =
            host::proc_spawn_app(alice, alice_desk.pid, "u.test.rt-collab".to_owned(), None)
                .await
                .expect("spawn alice rt-collab");
        let bob_collab =
            host::proc_spawn_app(bob, bob_desk.pid, "u.test.rt-collab".to_owned(), None)
                .await
                .expect("spawn bob rt-collab");
        let bob_viewer =
            host::proc_spawn_app(bob, bob_desk.pid, "u.test.rt-viewer".to_owned(), None)
                .await
                .expect("spawn bob rt-viewer");

        let alice_rt = host::srv_connect(
            alice,
            alice_collab.pid,
            CAP_REALTIME.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice connect realtime");
        let bob_rt = host::srv_connect(
            bob,
            bob_collab.pid,
            CAP_REALTIME.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob connect realtime");
        let viewer_rt = host::srv_connect(
            bob,
            bob_viewer.pid,
            CAP_REALTIME.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob viewer connect realtime");

        // Non-Space /var path cannot be subscribed for realtime.
        let var_err = host::srv_call(
            alice,
            alice_collab.pid,
            alice_rt.connection_id.clone(),
            "subscribe".to_owned(),
            json!({ "path": "/var/scratch.txt" }).to_string(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            var_err.code,
            ClientErrorCode::PermissionDenied | ClientErrorCode::NotFound
        ));

        let alice_sub = host::srv_call(
            alice,
            alice_collab.pid,
            alice_rt.connection_id.clone(),
            "subscribe".to_owned(),
            json!({ "path": "/docs/collab.txt" }).to_string(),
            None,
        )
        .await
        .expect("alice subscribe collab.txt");
        let alice_sub_val: Value =
            serde_json::from_str(&alice_sub.result_json).expect("parse subscribe result");
        assert_eq!(alice_sub_val["path"], "/docs/collab.txt");
        assert!(alice_sub_val["domainHex"].as_str().is_some());
        assert!(alice_sub_val["resourceHex"].as_str().is_some());

        // Wait for replicated VFS file /docs/collab.txt & /docs/collab2.txt to resolve on Bob.
        let bob_sub_val: Value = poll_until(
            Duration::from_secs(15),
            || {
                let conn_id = bob_rt.connection_id.clone();
                async move {
                    let r1 = host::srv_call(
                        bob,
                        bob_collab.pid,
                        conn_id.clone(),
                        "subscribe".to_owned(),
                        json!({ "path": "/docs/collab.txt" }).to_string(),
                        None,
                    )
                    .await
                    .ok()?;
                    let _ = host::srv_call(
                        bob,
                        bob_collab.pid,
                        conn_id,
                        "subscribe".to_owned(),
                        json!({ "path": "/docs/collab2.txt" }).to_string(),
                        None,
                    )
                    .await
                    .ok()?;
                    serde_json::from_str(&r1.result_json).ok()
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        assert_eq!(bob_sub_val["domainHex"], alice_sub_val["domainHex"]);
        assert_eq!(bob_sub_val["resourceHex"], alice_sub_val["resourceHex"]);

        let alice_events: Arc<Mutex<Vec<ServiceEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let bob_events: Arc<Mutex<Vec<ServiceEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let a_cap = Arc::clone(&alice_events);
        let b_cap = Arc::clone(&bob_events);
        host::subscribe_events(alice, 0, move |batch| {
            if !batch.service_events.is_empty()
                && let Ok(mut guard) = a_cap.lock()
            {
                guard.extend(batch.service_events);
            }
            true
        })
        .expect("subscribe alice events");
        host::subscribe_events(bob, 0, move |batch| {
            if !batch.service_events.is_empty()
                && let Ok(mut guard) = b_cap.lock()
            {
                guard.extend(batch.service_events);
            }
            true
        })
        .expect("subscribe bob events");

        // 1. Alice sends delta -> Bob receives ServiceEvent in WatchBatch.service_events.
        let delta_bytes = b"crdt-delta-v1".to_vec();
        let delivered_delta = poll_until(
            Duration::from_secs(15),
            || {
                let conn_id = alice_rt.connection_id.clone();
                let bob_conn = bob_rt.connection_id.clone();
                let payload = delta_bytes.clone();
                let cap = Arc::clone(&bob_events);
                async move {
                    let existing = cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| e.pid == bob_collab.pid && e.connection_id == bob_conn)
                            .cloned()
                    });
                    if existing.is_some() {
                        return existing;
                    }
                    let _ = host::srv_call(
                        alice,
                        alice_collab.pid,
                        conn_id,
                        "sendDelta".to_owned(),
                        json!({ "path": "/docs/collab.txt" }).to_string(),
                        Some(payload),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| e.pid == bob_collab.pid && e.connection_id == bob_conn)
                            .cloned()
                    })
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        assert_eq!(delivered_delta.service_id, CAP_REALTIME);
        assert_eq!(delivered_delta.binary_payload, Some(delta_bytes));
        let delta_meta: Value =
            serde_json::from_str(&delivered_delta.event_json).expect("parse delta event_json");
        assert_eq!(delta_meta["kind"], "delta");
        assert_eq!(delta_meta["path"], "/docs/collab.txt");
        assert_eq!(delta_meta["senderUserHex"], a_init.user_hex);

        // 2. Bob sends presence -> Alice receives presence ServiceEvent.
        let delivered_presence = poll_until(
            Duration::from_secs(15),
            || {
                let conn_id = bob_rt.connection_id.clone();
                let alice_conn = alice_rt.connection_id.clone();
                let cap = Arc::clone(&alice_events);
                async move {
                    let existing = cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| e.pid == alice_collab.pid && e.connection_id == alice_conn)
                            .cloned()
                    });
                    if existing.is_some() {
                        return existing;
                    }
                    let _ = host::srv_call(
                        bob,
                        bob_collab.pid,
                        conn_id,
                        "sendPresence".to_owned(),
                        json!({
                            "path": "/docs/collab.txt",
                            "cursor": 7,
                            "selectionEnd": 12,
                            "status": "editing"
                        })
                        .to_string(),
                        None,
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| e.pid == alice_collab.pid && e.connection_id == alice_conn)
                            .cloned()
                    })
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        assert_eq!(delivered_presence.service_id, CAP_REALTIME);
        let pres_meta: Value = serde_json::from_str(&delivered_presence.event_json)
            .expect("parse presence event_json");
        assert_eq!(pres_meta["kind"], "presence");
        assert_eq!(pres_meta["path"], "/docs/collab.txt");
        assert_eq!(pres_meta["senderUserHex"], b_init.user_hex);
        assert_eq!(pres_meta["cursor"], 7);
        assert_eq!(pres_meta["selectionEnd"], 12);
        assert_eq!(pres_meta["status"], "editing");

        // 3. Read-only mount app CAN subscribe and sendPresence, CANNOT sendDelta.
        host::srv_call(
            bob,
            bob_viewer.pid,
            viewer_rt.connection_id.clone(),
            "subscribe".to_owned(),
            json!({ "path": "/docs/collab.txt" }).to_string(),
            None,
        )
        .await
        .expect("viewer subscribe allowed on read-only mount");
        host::srv_call(
            bob,
            bob_viewer.pid,
            viewer_rt.connection_id.clone(),
            "sendPresence".to_owned(),
            json!({
                "path": "/docs/collab.txt",
                "cursor": 1,
                "selectionEnd": 1,
                "status": "viewing"
            })
            .to_string(),
            None,
        )
        .await
        .expect("viewer sendPresence allowed on read-only mount");
        let ro_err = host::srv_call(
            bob,
            bob_viewer.pid,
            viewer_rt.connection_id.clone(),
            "sendDelta".to_owned(),
            json!({ "path": "/docs/collab.txt" }).to_string(),
            Some(b"blocked".to_vec()),
        )
        .await
        .unwrap_err();
        assert_eq!(ro_err.code, ClientErrorCode::ReadOnly);

        // 4. Unsubscribe stops further delivery for /docs/collab.txt while /docs/collab2.txt continues delivering.
        let unsub_res = host::srv_call(
            bob,
            bob_collab.pid,
            bob_rt.connection_id.clone(),
            "unsubscribe".to_owned(),
            json!({ "path": "/docs/collab.txt" }).to_string(),
            None,
        )
        .await
        .expect("bob unsubscribe collab.txt");
        let unsub_val: Value =
            serde_json::from_str(&unsub_res.result_json).expect("parse unsubscribe result");
        assert_eq!(unsub_val["unsubscribed"], 1);

        if let Ok(mut guard) = bob_events.lock() {
            guard.clear();
        }
        let delta_after_unsub = b"delta-after-unsub".to_vec();
        let delta_collab2 = b"delta-collab2".to_vec();
        poll_until(
            Duration::from_secs(15),
            || {
                let conn_id = alice_rt.connection_id.clone();
                let bob_conn = bob_rt.connection_id.clone();
                let d1 = delta_after_unsub.clone();
                let d2 = delta_collab2.clone();
                let cap = Arc::clone(&bob_events);
                async move {
                    let has_c2 = cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| {
                                e.pid == bob_collab.pid
                                    && e.connection_id == bob_conn
                                    && e.binary_payload.as_ref() == Some(&d2)
                            })
                            .cloned()
                    });
                    if has_c2.is_some() {
                        return has_c2;
                    }
                    let _ = host::srv_call(
                        alice,
                        alice_collab.pid,
                        conn_id.clone(),
                        "sendDelta".to_owned(),
                        json!({ "path": "/docs/collab.txt" }).to_string(),
                        Some(d1),
                    )
                    .await;
                    let _ = host::srv_call(
                        alice,
                        alice_collab.pid,
                        conn_id,
                        "sendDelta".to_owned(),
                        json!({ "path": "/docs/collab2.txt" }).to_string(),
                        Some(d2),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    None
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        {
            let bob_recorded = bob_events.lock().expect("lock bob events");
            assert!(
                !bob_recorded
                    .iter()
                    .filter(|e| e.pid == bob_collab.pid && e.connection_id == bob_rt.connection_id)
                    .any(|e| {
                        serde_json::from_str::<Value>(&e.event_json)
                            .ok()
                            .and_then(|v| v["path"].as_str().map(str::to_owned))
                            .as_deref()
                            == Some("/docs/collab.txt")
                    }),
                "unsubscribed connection must no longer receive /docs/collab.txt deltas"
            );
        }

        // 5. Revoking or rebinding a mount immediately prunes realtime subscriptions so no stale frames leak.
        host::vfs_mkdir(alice, alice_files.pid, "/space/other".to_owned(), None)
            .await
            .expect("mkdir other");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/other/other.txt".to_owned(),
            b"other".to_vec(),
        )
        .await
        .expect("write other.txt");

        host::srv_call(
            bob,
            bob_collab.pid,
            bob_rt.connection_id.clone(),
            "subscribe".to_owned(),
            json!({ "path": "/docs/collab.txt" }).to_string(),
            None,
        )
        .await
        .expect("bob resubscribe collab.txt before revoke");

        host::proc_revoke_mount(bob, bob_collab.pid, "/docs".to_owned())
            .await
            .expect("revoke /docs mount on bob_collab");

        if let Ok(mut guard) = bob_events.lock() {
            guard.clear();
        }
        let delta_after_revoke = b"delta-after-mount-revoke".to_vec();
        poll_until(
            Duration::from_secs(15),
            || {
                let conn_id = alice_rt.connection_id.clone();
                let viewer_conn = viewer_rt.connection_id.clone();
                let payload = delta_after_revoke.clone();
                let cap = Arc::clone(&bob_events);
                async move {
                    let viewer_got = cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| {
                                e.pid == bob_viewer.pid
                                    && e.connection_id == viewer_conn
                                    && e.binary_payload.as_ref() == Some(&payload)
                            })
                            .cloned()
                    });
                    if viewer_got.is_some() {
                        return viewer_got;
                    }
                    let _ = host::srv_call(
                        alice,
                        alice_collab.pid,
                        conn_id,
                        "sendDelta".to_owned(),
                        json!({ "path": "/docs/collab.txt" }).to_string(),
                        Some(payload),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    None
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        {
            let bob_recorded = bob_events.lock().expect("lock bob events after revoke");
            assert!(
                !bob_recorded.iter().any(|e| e.pid == bob_collab.pid),
                "revoked mount must immediately stop realtime frames on bob_collab"
            );
        }

        // Rebinding /docs to /other must NOT resume leaked frames from /docs/collab.txt.
        host::proc_grant_mount(
            bob,
            bob_collab.pid,
            "/docs".to_owned(),
            "/other".to_owned(),
            true,
        )
        .await
        .expect("rebind /docs to /other on bob_collab");
        let send_rebound_err = host::srv_call(
            bob,
            bob_collab.pid,
            bob_rt.connection_id.clone(),
            "sendDelta".to_owned(),
            json!({ "path": "/docs/collab.txt" }).to_string(),
            Some(b"should-fail".to_vec()),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            send_rebound_err.code,
            ClientErrorCode::NotFound | ClientErrorCode::PermissionDenied
        ));

        if let Ok(mut guard) = bob_events.lock() {
            guard.clear();
        }
        let delta_after_rebind = b"delta-after-mount-rebind".to_vec();
        poll_until(
            Duration::from_secs(15),
            || {
                let conn_id = alice_rt.connection_id.clone();
                let viewer_conn = viewer_rt.connection_id.clone();
                let payload = delta_after_rebind.clone();
                let cap = Arc::clone(&bob_events);
                async move {
                    let viewer_got = cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| {
                                e.pid == bob_viewer.pid
                                    && e.connection_id == viewer_conn
                                    && e.binary_payload.as_ref() == Some(&payload)
                            })
                            .cloned()
                    });
                    if viewer_got.is_some() {
                        return viewer_got;
                    }
                    let _ = host::srv_call(
                        alice,
                        alice_collab.pid,
                        conn_id,
                        "sendDelta".to_owned(),
                        json!({ "path": "/docs/collab.txt" }).to_string(),
                        Some(payload),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    None
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        {
            let bob_recorded = bob_events.lock().expect("lock bob events after rebind");
            assert!(
                !bob_recorded.iter().any(|e| e.pid == bob_collab.pid),
                "rebound mount must not receive leaked frames from previous Space target"
            );
        }

        // 6. Concurrent subscribe + revoke/rebind race must never install a stale subscription at the new epoch.
        for round in 0..8_u32 {
            host::proc_grant_mount(
                bob,
                bob_collab.pid,
                "/docs".to_owned(),
                "/docs".to_owned(),
                true,
            )
            .await
            .expect("restore /docs -> /docs before race round");

            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);
            let sub_conn = bob_rt.connection_id.clone();
            let bob_pid = bob_collab.pid;

            let sub_task = tokio::spawn(async move {
                b1.wait().await;
                let _ = host::srv_call(
                    bob,
                    bob_pid,
                    sub_conn,
                    "subscribe".to_owned(),
                    json!({ "path": "/docs/collab.txt" }).to_string(),
                    None,
                )
                .await;
            });
            let revoke_task = tokio::spawn(async move {
                b2.wait().await;
                let _ = host::proc_revoke_mount(bob, bob_pid, "/docs".to_owned()).await;
                let _ = host::proc_grant_mount(
                    bob,
                    bob_pid,
                    "/docs".to_owned(),
                    "/other".to_owned(),
                    true,
                )
                .await;
            });
            sub_task.await.expect("sub race task");
            revoke_task.await.expect("revoke race task");

            if let Ok(mut guard) = bob_events.lock() {
                guard.clear();
            }
            let race_payload = format!("delta-after-race-{round}").into_bytes();
            poll_until(
                Duration::from_secs(15),
                || {
                    let conn_id = alice_rt.connection_id.clone();
                    let viewer_conn = viewer_rt.connection_id.clone();
                    let payload = race_payload.clone();
                    let cap = Arc::clone(&bob_events);
                    async move {
                        let viewer_got = cap.lock().ok().and_then(|g| {
                            g.iter()
                                .find(|e| {
                                    e.pid == bob_viewer.pid
                                        && e.connection_id == viewer_conn
                                        && e.binary_payload.as_ref() == Some(&payload)
                                })
                                .cloned()
                        });
                        if viewer_got.is_some() {
                            return viewer_got;
                        }
                        let _ = host::srv_call(
                            alice,
                            alice_collab.pid,
                            conn_id,
                            "sendDelta".to_owned(),
                            json!({ "path": "/docs/collab.txt" }).to_string(),
                            Some(payload),
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        None
                    }
                },
                || {
                    Box::pin(async move {
                        let _ = host::trigger_sync(alice).await;
                        let _ = host::trigger_sync(bob).await;
                    })
                },
            )
            .await;

            let bob_recorded = bob_events.lock().expect("lock bob events after race");
            assert!(
                !bob_recorded.iter().any(|e| e.pid == bob_collab.pid),
                "concurrent subscribe/revoke/rebind round {round} must never leak frames to rebound mount"
            );
        }

        // 7. Same-path file move + replacement (R1 / F1):
        // Restore Bob's /docs -> /docs mount and subscribe bob_collab to /docs/collab.txt.
        // Then move /docs/collab.txt outside the granted subtree (/other/moved.txt) and write
        // a brand-new file at /docs/collab.txt WITHOUT changing Bob's mount epoch.
        // Deltas on the moved original file (/other/moved.txt) MUST NOT leak to bob_collab!
        host::proc_grant_mount(
            bob,
            bob_collab.pid,
            "/docs".to_owned(),
            "/docs".to_owned(),
            true,
        )
        .await
        .expect("restore /docs -> /docs on bob_collab");
        host::srv_call(
            bob,
            bob_collab.pid,
            bob_rt.connection_id.clone(),
            "subscribe".to_owned(),
            json!({ "path": "/docs/collab.txt" }).to_string(),
            None,
        )
        .await
        .expect("resubscribe bob_collab to /docs/collab.txt");

        // Move /space/docs/collab.txt -> /space/other/moved.txt and replace /space/docs/collab.txt
        // with a new ResourceId at the exact same pathname.
        host::vfs_rename(
            alice,
            alice_files.pid,
            "/space/docs/collab.txt".to_owned(),
            "/space/other/moved.txt".to_owned(),
        )
        .await
        .expect("move collab.txt to /other/moved.txt");
        host::vfs_write(
            alice,
            alice_files.pid,
            "/space/docs/collab.txt".to_owned(),
            b"brand-new-replacement-file".to_vec(),
        )
        .await
        .expect("write replacement /docs/collab.txt");

        // Grant /other to alice_collab and bob_viewer (NOT bob_collab, whose /docs mount epoch stays untouched!).
        host::proc_grant_mount(
            alice,
            alice_collab.pid,
            "/other".to_owned(),
            "/other".to_owned(),
            true,
        )
        .await
        .expect("grant /other to alice_collab");
        host::proc_grant_mount(
            bob,
            bob_viewer.pid,
            "/other".to_owned(),
            "/other".to_owned(),
            false,
        )
        .await
        .expect("grant /other to bob_viewer");

        // Wait until Bob has synced BOTH /other/moved.txt AND the replacement /docs/collab.txt.
        poll_until(
            Duration::from_secs(15),
            || {
                let viewer_conn = viewer_rt.connection_id.clone();
                async move {
                    let bytes = host::vfs_read(bob, bob_collab.pid, "/docs/collab.txt".to_owned())
                        .await
                        .ok()?;
                    if bytes != b"brand-new-replacement-file" {
                        return None;
                    }
                    host::srv_call(
                        bob,
                        bob_viewer.pid,
                        viewer_conn,
                        "subscribe".to_owned(),
                        json!({ "path": "/other/moved.txt" }).to_string(),
                        None,
                    )
                    .await
                    .ok()
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        if let Ok(mut guard) = bob_events.lock() {
            guard.clear();
        }
        let moved_payload = b"secret-delta-on-moved-original-resource".to_vec();
        poll_until(
            Duration::from_secs(15),
            || {
                let conn_id = alice_rt.connection_id.clone();
                let viewer_conn = viewer_rt.connection_id.clone();
                let payload = moved_payload.clone();
                let cap = Arc::clone(&bob_events);
                async move {
                    let viewer_got = cap.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| {
                                e.pid == bob_viewer.pid
                                    && e.connection_id == viewer_conn
                                    && e.binary_payload.as_ref() == Some(&payload)
                            })
                            .cloned()
                    });
                    if viewer_got.is_some() {
                        return viewer_got;
                    }
                    let _ = host::srv_call(
                        alice,
                        alice_collab.pid,
                        conn_id,
                        "sendDelta".to_owned(),
                        json!({ "path": "/other/moved.txt" }).to_string(),
                        Some(payload),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    None
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        {
            let bob_recorded = bob_events
                .lock()
                .expect("lock bob events after same-path replacement");
            assert!(
                !bob_recorded.iter().any(|e| e.pid == bob_collab.pid),
                "moving /docs/collab.txt to /other/moved.txt and replacing /docs/collab.txt must prune stale resource subscription even without mount epoch change"
            );
        }

        host::close_node(bob).await.expect("close bob");
        host::close_node(alice).await.expect("close alice");
    });
}

#[test]
fn service_bus_event_bus_isolates_spaces_enforces_sys_prefix_and_activates_units() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("event-bus");
        let dir = root.0.join("alice");
        let key = dir.join("store.key").to_string_lossy().into_owned();

        host::init_node(
            dir.to_string_lossy().into_owned(),
            Some(key.clone()),
            Some(root.0.join("alice.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init alice");
        let node = host::open_node(dir.to_string_lossy().into_owned(), Some(key), None, true)
            .await
            .expect("open alice");

        let space_a = host::create_space(node, "Space A".to_owned())
            .await
            .expect("create space A");
        let space_b = host::create_space(node, "Space B".to_owned())
            .await
            .expect("create space B");

        let desk_a = host::proc_spawn_desktop(
            node,
            space_a.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn desk A");
        let files_a = host::proc_spawn_app(node, desk_a.pid, PKG_FILES.to_owned(), None)
            .await
            .expect("spawn files A");
        let store_a = host::proc_spawn_app(node, desk_a.pid, PKG_APP_STORE.to_owned(), None)
            .await
            .expect("spawn store A");

        let desk_b = host::proc_spawn_desktop(
            node,
            space_b.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn desk B");
        let files_b = host::proc_spawn_app(node, desk_b.pid, PKG_FILES.to_owned(), None)
            .await
            .expect("spawn files B");
        let store_b = host::proc_spawn_app(node, desk_b.pid, PKG_APP_STORE.to_owned(), None)
            .await
            .expect("spawn store B");

        // Write packages into Space A: u.test.event-worker (with units) & u.test.event-pub.
        host::vfs_mkdir(
            node,
            files_a.pid,
            "/space/apps".to_owned(),
            Some(VfsWritePolicy::ManagersOnly),
        )
        .await
        .expect("mkdir apps A");
        host::vfs_mkdir(
            node,
            files_a.pid,
            "/space/apps/u.test.event-worker".to_owned(),
            None,
        )
        .await
        .expect("mkdir event-worker");
        host::vfs_write(
            node,
            files_a.pid,
            "/space/apps/u.test.event-worker/manifest.json".to_owned(),
            json!({
                "schema_version": 1,
                "id": "u.test.event-worker",
                "name": "Event Worker",
                "version": "1",
                "units": [
                    {
                        "id": "main",
                        "kind": "surface",
                        "entry": "index.html",
                        "ui_kit": true,
                        "launch_mode": "single_instance",
                        "activation": "manual",
                        "capabilities": [CAP_EVENT_BUS, CAP_REALTIME],
                        "requested_mounts": []
                    },
                    {
                        "id": "order-indexer",
                        "kind": "service",
                        "entry": "worker.html",
                        "launch_mode": "single_instance",
                        "activation": "on_demand",
                        "triggers": [
                            { "kind": "topic", "topic": "orders.*" },
                            { "kind": "vfs_change", "mount": "/data" }
                        ],
                        "capabilities": [CAP_EVENT_BUS, CAP_SERVICE_BACKGROUND],
                        "requested_mounts": [
                            { "mount_point": "/data", "space_subpath": "/", "writable": false }
                        ]
                    }
                ]
            })
            .to_string()
            .into_bytes(),
        )
        .await
        .expect("write worker manifest");
        host::vfs_write(
            node,
            files_a.pid,
            "/space/apps/u.test.event-worker/index.html".to_owned(),
            b"<h1>Worker Surface</h1>".to_vec(),
        )
        .await
        .expect("write worker index");
        host::vfs_write(
            node,
            files_a.pid,
            "/space/apps/u.test.event-worker/worker.html".to_owned(),
            b"<script>// worker</script>".to_vec(),
        )
        .await
        .expect("write worker.html");

        let pub_manifest = json!({
            "schema_version": 1,
            "id": "u.test.event-pub",
            "name": "Event Publisher",
            "version": "1",
            "entry": "index.html",
            "capabilities": [CAP_EVENT_BUS],
            "requested_mounts": []
        })
        .to_string()
        .into_bytes();
        host::vfs_mkdir(
            node,
            files_a.pid,
            "/space/apps/u.test.event-pub".to_owned(),
            None,
        )
        .await
        .expect("mkdir event-pub A");
        host::vfs_write(
            node,
            files_a.pid,
            "/space/apps/u.test.event-pub/manifest.json".to_owned(),
            pub_manifest.clone(),
        )
        .await
        .expect("write event-pub manifest A");
        host::vfs_write(
            node,
            files_a.pid,
            "/space/apps/u.test.event-pub/index.html".to_owned(),
            b"<h1>Publisher A</h1>".to_vec(),
        )
        .await
        .expect("write event-pub index A");

        // Write and install u.test.event-pub in Space B.
        host::vfs_mkdir(
            node,
            files_b.pid,
            "/space/apps".to_owned(),
            Some(VfsWritePolicy::ManagersOnly),
        )
        .await
        .expect("mkdir apps B");
        host::vfs_mkdir(
            node,
            files_b.pid,
            "/space/apps/u.test.event-pub".to_owned(),
            None,
        )
        .await
        .expect("mkdir event-pub B");
        host::vfs_write(
            node,
            files_b.pid,
            "/space/apps/u.test.event-pub/manifest.json".to_owned(),
            pub_manifest,
        )
        .await
        .expect("write event-pub manifest B");
        host::vfs_write(
            node,
            files_b.pid,
            "/space/apps/u.test.event-pub/index.html".to_owned(),
            b"<h1>Publisher B</h1>".to_vec(),
        )
        .await
        .expect("write event-pub index B");

        host::pkg_install_or_update(
            node,
            store_a.pid,
            None,
            "u.test.event-worker".to_owned(),
            vec![AppMountSpec {
                mount_point: "/data".to_owned(),
                space_subpath: "/".to_owned(),
                writable: false,
            }],
            vec![
                CAP_EVENT_BUS.to_owned(),
                CAP_REALTIME.to_owned(),
                CAP_SERVICE_BACKGROUND.to_owned(),
            ],
            PackageAvailabilityKind::SpaceScoped,
            20_000,
        )
        .await
        .expect("install event-worker A");
        host::pkg_install_or_update(
            node,
            store_a.pid,
            None,
            "u.test.event-pub".to_owned(),
            vec![],
            vec![CAP_EVENT_BUS.to_owned()],
            PackageAvailabilityKind::SpaceScoped,
            21_000,
        )
        .await
        .expect("install event-pub A");
        host::pkg_install_or_update(
            node,
            store_b.pid,
            None,
            "u.test.event-pub".to_owned(),
            vec![],
            vec![CAP_EVENT_BUS.to_owned()],
            PackageAvailabilityKind::SpaceScoped,
            22_000,
        )
        .await
        .expect("install event-pub B");

        // Capability check: PKG_FILES cannot connect to CAP_EVENT_BUS.
        let files_denied = host::srv_connect(
            node,
            files_a.pid,
            CAP_EVENT_BUS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(files_denied.code, ClientErrorCode::PermissionDenied);

        let pub_a = host::proc_spawn_app(node, desk_a.pid, "u.test.event-pub".to_owned(), None)
            .await
            .expect("spawn pub A");
        let worker_main =
            host::proc_spawn_app(node, desk_a.pid, "u.test.event-worker".to_owned(), None)
                .await
                .expect("spawn worker main");
        let pub_b = host::proc_spawn_app(node, desk_b.pid, "u.test.event-pub".to_owned(), None)
            .await
            .expect("spawn pub B");

        let pub_a_conn = host::srv_connect(
            node,
            pub_a.pid,
            CAP_EVENT_BUS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("connect pub A");
        let worker_main_conn = host::srv_connect(
            node,
            worker_main.pid,
            CAP_EVENT_BUS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("connect worker main");
        let sub_b_conn = host::srv_connect(
            node,
            pub_b.pid,
            CAP_EVENT_BUS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("connect sub B");
        let pub_b_conn = host::srv_connect(
            node,
            pub_b.pid,
            CAP_EVENT_BUS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("connect pub B");

        host::srv_call(
            node,
            worker_main.pid,
            worker_main_conn.connection_id.clone(),
            "subscribe".to_owned(),
            json!({ "topics": ["orders.*"] }).to_string(),
            None,
        )
        .await
        .expect("worker main subscribe orders.*");
        host::srv_call(
            node,
            pub_b.pid,
            sub_b_conn.connection_id.clone(),
            "subscribe".to_owned(),
            json!({ "topics": ["*"] }).to_string(),
            None,
        )
        .await
        .expect("Space B subscribe *");

        // listTriggers returns both topic and VFS triggers; filtered topic query narrows it cleanly.
        let all_triggers_res = host::srv_call(
            node,
            pub_a.pid,
            pub_a_conn.connection_id.clone(),
            "listTriggers".to_owned(),
            "{}".to_owned(),
            None,
        )
        .await
        .expect("listTriggers all");
        let all_triggers_val: Value =
            serde_json::from_str(&all_triggers_res.result_json).expect("parse listTriggers");
        let all_triggers = all_triggers_val["triggers"]
            .as_array()
            .expect("triggers array");
        assert!(all_triggers.iter().any(|t| {
            t["appId"] == "u.test.event-worker"
                && t["unitId"] == "order-indexer"
                && t["trigger"]["kind"] == "topic"
                && t["trigger"]["topic"] == "orders.*"
        }));
        assert!(all_triggers.iter().any(|t| {
            t["appId"] == "u.test.event-worker"
                && t["unitId"] == "order-indexer"
                && t["trigger"]["kind"] == "vfs_change"
                && t["trigger"]["mount"] == "/data"
        }));

        let filtered_res = host::srv_call(
            node,
            pub_a.pid,
            pub_a_conn.connection_id.clone(),
            "listTriggers".to_owned(),
            json!({ "topic": "orders.created" }).to_string(),
            None,
        )
        .await
        .expect("listTriggers filtered");
        let filtered_val: Value =
            serde_json::from_str(&filtered_res.result_json).expect("parse filtered triggers");
        let filtered = filtered_val["triggers"]
            .as_array()
            .expect("filtered triggers");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0]["appId"], "u.test.event-worker");
        assert_eq!(filtered[0]["unitId"], "order-indexer");

        // Apps cannot spoof kernel-reserved `sys.*` topics.
        let sys_err = host::srv_call(
            node,
            pub_a.pid,
            pub_a_conn.connection_id.clone(),
            "publish".to_owned(),
            json!({ "topic": "sys.vfs.changed" }).to_string(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(sys_err.code, ClientErrorCode::PermissionDenied);

        let recorded: Arc<Mutex<Vec<ServiceEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_cap = Arc::clone(&recorded);
        host::subscribe_events(node, 0, move |batch| {
            if !batch.service_events.is_empty()
                && let Ok(mut guard) = rec_cap.lock()
            {
                guard.extend(batch.service_events);
            }
            true
        })
        .expect("subscribe node events");

        // Publish orders.created in Space A -> delivers locally & activates order-indexer service unit.
        let pub_res = host::srv_call(
            node,
            pub_a.pid,
            pub_a_conn.connection_id.clone(),
            "publish".to_owned(),
            json!({
                "topic": "orders.created",
                "payloadJson": r#"{"id":42}"#
            })
            .to_string(),
            Some(b"raw".to_vec()),
        )
        .await
        .expect("publish orders.created");
        let pub_val: Value =
            serde_json::from_str(&pub_res.result_json).expect("parse publish result");
        assert_eq!(pub_val["topic"], "orders.created");
        assert_eq!(pub_val["deliveredConnections"], 1);
        let triggered = pub_val["triggeredUnits"]
            .as_array()
            .expect("triggeredUnits array");
        let indexer_outcome = triggered
            .iter()
            .find(|u| u["appId"] == "u.test.event-worker" && u["unitId"] == "order-indexer")
            .expect("order-indexer outcome");
        assert_eq!(indexer_outcome["activated"], true);
        assert_eq!(indexer_outcome["spawned"], true);
        let worker_pid = indexer_outcome["pid"].as_u64().expect("worker pid");

        // Flush Space B's subscriber stream with a Space B publish so we can verify isolation deterministically.
        host::srv_call(
            node,
            pub_b.pid,
            pub_b_conn.connection_id.clone(),
            "publish".to_owned(),
            json!({ "topic": "spaceb.ping" }).to_string(),
            None,
        )
        .await
        .expect("publish spaceb.ping");

        let (a_ev, b_ping_ev) = poll_until(
            Duration::from_secs(5),
            || {
                let cap = Arc::clone(&recorded);
                let w_conn = worker_main_conn.connection_id.clone();
                let b_conn = sub_b_conn.connection_id.clone();
                async move {
                    let guard = cap.lock().ok()?;
                    let a_match = guard.iter().find(|e| e.connection_id == w_conn).cloned()?;
                    let b_match = guard
                        .iter()
                        .find(|e| {
                            e.connection_id == b_conn
                                && serde_json::from_str::<Value>(&e.event_json)
                                    .ok()
                                    .and_then(|v| v["topic"].as_str().map(str::to_owned))
                                    .as_deref()
                                    == Some("spaceb.ping")
                        })
                        .cloned()?;
                    Some((a_match, b_match))
                }
            },
            || Box::pin(async {}),
        )
        .await;

        assert_eq!(a_ev.service_id, CAP_EVENT_BUS);
        assert_eq!(a_ev.binary_payload, Some(b"raw".to_vec()));
        let a_meta: Value = serde_json::from_str(&a_ev.event_json).expect("parse space A event");
        assert_eq!(a_meta["topic"], "orders.created");
        assert_eq!(a_meta["senderAppId"], "u.test.event-pub");
        assert_eq!(a_meta["senderPid"], pub_a.pid);
        assert_eq!(a_meta["spaceHex"], space_a.space_hex);
        assert_eq!(a_meta["payload"]["id"], 42);

        let b_meta: Value =
            serde_json::from_str(&b_ping_ev.event_json).expect("parse space B ping");
        assert_eq!(b_meta["topic"], "spaceb.ping");
        assert!(
            recorded
                .lock()
                .expect("lock recorded")
                .iter()
                .filter(|e| e.connection_id == sub_b_conn.connection_id)
                .all(|e| {
                    serde_json::from_str::<Value>(&e.event_json)
                        .ok()
                        .and_then(|v| v["topic"].as_str().map(str::to_owned))
                        .as_deref()
                        != Some("orders.created")
                }),
            "Space B wildcard subscriber must never see Space A events"
        );

        // Verify worker service unit is running and strictly capability-narrowed.
        let procs = host::proc_list(node, desk_a.pid)
            .await
            .expect("proc_list space A");
        assert!(procs.iter().any(|p| p.pid == worker_pid));

        let worker_eb = host::srv_connect(
            node,
            worker_pid,
            CAP_EVENT_BUS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("worker unit allowed CAP_EVENT_BUS");
        assert_eq!(worker_eb.service_id, CAP_EVENT_BUS);

        let worker_rt_denied = host::srv_connect(
            node,
            worker_pid,
            CAP_REALTIME.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(worker_rt_denied.code, ClientErrorCode::PermissionDenied);

        // Second publish on orders.* is idempotent for the running single_instance service unit.
        let pub_res_2 = host::srv_call(
            node,
            pub_a.pid,
            pub_a_conn.connection_id.clone(),
            "publish".to_owned(),
            json!({ "topic": "orders.updated" }).to_string(),
            None,
        )
        .await
        .expect("publish orders.updated");
        let pub_val_2: Value =
            serde_json::from_str(&pub_res_2.result_json).expect("parse publish 2 result");
        let triggered_2 = pub_val_2["triggeredUnits"]
            .as_array()
            .expect("triggeredUnits 2");
        let outcome_2 = triggered_2
            .iter()
            .find(|u| u["appId"] == "u.test.event-worker" && u["unitId"] == "order-indexer")
            .expect("order-indexer outcome 2");
        assert_eq!(outcome_2["activated"], true);
        assert_eq!(outcome_2["spawned"], false);
        assert_eq!(outcome_2["pid"], worker_pid);

        // Killing the subscribing process automatically removes its event-bus subscription.
        host::proc_kill(node, worker_main.pid)
            .await
            .expect("kill worker main");
        let pub_res_3 = host::srv_call(
            node,
            pub_a.pid,
            pub_a_conn.connection_id,
            "publish".to_owned(),
            json!({ "topic": "orders.closed" }).to_string(),
            None,
        )
        .await
        .expect("publish orders.closed");
        let pub_val_3: Value =
            serde_json::from_str(&pub_res_3.result_json).expect("parse publish 3 result");
        assert_eq!(pub_val_3["deliveredConnections"], 0);

        host::close_node(node).await.expect("close node");
    });
}
