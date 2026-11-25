#![cfg(not(target_arch = "wasm32"))]

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use client_core::host;
use client_core::{ClientErrorCode, MemberRole, ServiceEvent, SpaceInfo, TargetKindInfo};
use serde_json::{Value, json};
use space_apps::{CAP_CONVERSATIONS, CAP_MEMBER_CHANNEL, PKG_CHAT, PKG_FILES};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "client-core-srv-e2e-{}-{tag}-{seq}",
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
fn service_bus_conversations_and_member_channel_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("srv");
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

        let space = host::create_space(alice, "Chat Space".to_owned())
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
        let alice_chat = host::proc_spawn_app(alice, alice_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn alice chat");
        let bob_chat = host::proc_spawn_app(bob, bob_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn bob chat");

        // Capability denial for unprivileged app.
        let denied_conv = host::srv_connect(
            alice,
            alice_files.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(denied_conv.code, ClientErrorCode::PermissionDenied);

        let denied_mc = host::srv_connect(
            alice,
            alice_files.pid,
            CAP_MEMBER_CHANNEL.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(denied_mc.code, ClientErrorCode::PermissionDenied);

        // Unsupported service / version range errors on authorized app.
        let unsupported_srv = host::srv_connect(
            alice,
            alice_chat.pid,
            "com.noosalt.unknown@1".to_owned(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(unsupported_srv.code, ClientErrorCode::Unsupported);

        let unsupported_ver = host::srv_connect(
            alice,
            alice_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("^2".to_owned()),
        )
        .await
        .unwrap_err();
        assert_eq!(unsupported_ver.code, ClientErrorCode::Unsupported);

        // Connect authorized service handles.
        let alice_conv = host::srv_connect(
            alice,
            alice_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice connect conversations");
        let alice_mc = host::srv_connect(
            alice,
            alice_chat.pid,
            CAP_MEMBER_CHANNEL.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice connect member-channel");
        let bob_conv = host::srv_connect(
            bob,
            bob_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob connect conversations");
        let bob_mc = host::srv_connect(
            bob,
            bob_chat.pid,
            CAP_MEMBER_CHANNEL.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob connect member-channel");

        // Cross-PID hijack guard on srv_call & srv_disconnect.
        let hijack_call = host::srv_call(
            alice,
            alice_files.pid,
            alice_conv.connection_id.clone(),
            "list".to_owned(),
            "{}".to_owned(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(hijack_call.code, ClientErrorCode::PermissionDenied);

        let hijack_close =
            host::srv_disconnect(alice, alice_files.pid, alice_conv.connection_id.clone())
                .await
                .unwrap_err();
        assert_eq!(hijack_close.code, ClientErrorCode::PermissionDenied);

        // List default #general channel & create #engineering channel.
        let list_res = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "list".to_owned(),
            "{}".to_owned(),
            None,
        )
        .await
        .expect("list initial conversations");
        let initial_convs: Vec<Value> =
            serde_json::from_str(&list_res.result_json).expect("parse list JSON");
        assert!(
            initial_convs
                .iter()
                .any(|c| c["conversationId"] == "channel:general")
        );

        let chan_res = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "createChannel".to_owned(),
            json!({ "title": "engineering" }).to_string(),
            None,
        )
        .await
        .expect("create engineering channel");
        let chan_json: Value = serde_json::from_str(&chan_res.result_json).expect("parse channel");
        assert!(
            chan_json["conversationId"]
                .as_str()
                .is_some_and(|s| s.starts_with("channel:engineering"))
        );

        // Create 1:1 DM with Bob + send binary attachment + verify idempotent retry deduplication.
        let dm_res = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "createPrivate".to_owned(),
            json!({
                "kind": "Dm",
                "participantUserHexes": [b_init.user_hex]
            })
            .to_string(),
            None,
        )
        .await
        .expect("create DM");
        let dm_json: Value = serde_json::from_str(&dm_res.result_json).expect("parse DM");
        assert_eq!(dm_json["inviteFilePath"], Value::String(String::new()));
        let dm_id = dm_json["conversation"]["conversationId"]
            .as_str()
            .expect("dm id")
            .to_owned();
        assert!(dm_id.starts_with("priv:"));

        if let Ok(entries) =
            host::list_directory(alice, space.space_hex.clone(), vec![".chat".to_owned()]).await
        {
            assert!(
                !entries.iter().any(|e| e.name == "invites"),
                "parent space must not contain /.chat/invites"
            );
        }

        let attachment_bytes = b"binary-secret-payload".to_vec();
        let send1 = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": dm_id,
                "clientMessageId": "msg-e2e-1",
                "body": "hello via srv",
                "attachmentName": "doc.bin"
            })
            .to_string(),
            Some(attachment_bytes.clone()),
        )
        .await
        .expect("send message");
        let send1_json: Value = serde_json::from_str(&send1.result_json).expect("parse send1");
        assert_eq!(send1_json["deduplicated"], Value::Bool(false));
        let msg1_res_hex = send1_json["message"]["resourceHex"]
            .as_str()
            .expect("resourceHex")
            .to_owned();

        let retry = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": dm_id,
                "clientMessageId": "msg-e2e-1",
                "body": "hello via srv",
                "attachmentName": "doc.bin"
            })
            .to_string(),
            Some(attachment_bytes.clone()),
        )
        .await
        .expect("idempotent retry");
        let retry_json: Value = serde_json::from_str(&retry.result_json).expect("parse retry");
        assert_eq!(retry_json["deduplicated"], Value::Bool(true));
        assert_eq!(retry_json["message"]["resourceHex"], msg1_res_hex);

        // Bob accepts DM automatically on list and sees the verified message & raw attachment.
        let bob_msgs: Vec<Value> = poll_until(
            Duration::from_secs(20),
            || async {
                let list = host::srv_call(
                    bob,
                    bob_chat.pid,
                    bob_conv.connection_id.clone(),
                    "list".to_owned(),
                    "{}".to_owned(),
                    None,
                )
                .await
                .ok()?;
                let convs: Vec<Value> = serde_json::from_str(&list.result_json).ok()?;
                if !convs.iter().any(|c| c["conversationId"] == dm_id) {
                    return None;
                }
                let msgs_call = host::srv_call(
                    bob,
                    bob_chat.pid,
                    bob_conv.connection_id.clone(),
                    "listMessages".to_owned(),
                    json!({ "conversationId": dm_id }).to_string(),
                    None,
                )
                .await
                .ok()?;
                let msgs: Vec<Value> = serde_json::from_str(&msgs_call.result_json).ok()?;
                (!msgs.is_empty()).then_some(msgs)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        assert_eq!(bob_msgs.len(), 1);
        assert_eq!(bob_msgs[0]["body"], "hello via srv");
        assert_eq!(bob_msgs[0]["authorUserHex"], a_init.user_hex);
        let att_res_hex = bob_msgs[0]["attachments"][0]["resourceHex"]
            .as_str()
            .expect("attachment resourceHex")
            .to_owned();

        let att_read = host::srv_call(
            bob,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "readAttachment".to_owned(),
            json!({
                "conversationId": dm_id,
                "resourceHex": att_res_hex
            })
            .to_string(),
            None,
        )
        .await
        .expect("read attachment");
        assert_eq!(att_read.binary_key.as_deref(), Some("bytes"));
        assert_eq!(att_read.binary_payload, Some(attachment_bytes));

        // Bob marks the DM read via uniform Pub/Sub watermark and Alice observes both Delivered and Read.
        let read_res = host::srv_call(
            bob,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "markRead".to_owned(),
            json!({
                "conversationId": dm_id,
                "upToMessageId": "msg-e2e-1",
                "upToSentAtMs": bob_msgs[0]["sentAtMs"]
            })
            .to_string(),
            None,
        )
        .await
        .expect("bob markRead");
        let read_json: Value = serde_json::from_str(&read_res.result_json).expect("parse read_res");
        assert_eq!(read_json["deliveredDirect"], 1);
        assert_eq!(read_json["storedCustodians"], 0);
        assert_eq!(read_json["broadcast"], Value::Bool(true));

        let alice_receipts =
            poll_until(
                Duration::from_secs(10),
                || async {
                    let r_call = host::srv_call(
                        alice,
                        alice_chat.pid,
                        alice_conv.connection_id.clone(),
                        "receipts".to_owned(),
                        json!({ "conversationId": dm_id }).to_string(),
                        None,
                    )
                    .await
                    .ok()?;
                    let r_json: Value = serde_json::from_str(&r_call.result_json).ok()?;
                    let has_read = r_json["read"].as_array()?.iter().any(|e| {
                        e["userHex"] == b_init.user_hex && e["upToMessageId"] == "msg-e2e-1"
                    });
                    let has_delivered = r_json["delivered"].as_array()?.iter().any(|e| {
                        e["userHex"] == b_init.user_hex && e["upToMessageId"] == "msg-e2e-1"
                    });
                    (has_read && has_delivered).then_some(r_json)
                },
                || Box::pin(async {}),
            )
            .await;
        assert!(
            alice_receipts["read"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );

        // Member-channel real-time push arrives pre-routed in Bob's WatchBatch.service_events.
        let received_service_events: Arc<Mutex<Vec<ServiceEvent>>> =
            Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&received_service_events);
        host::subscribe_events(bob, 0, move |batch| {
            if !batch.service_events.is_empty()
                && let Ok(mut guard) = captured.lock()
            {
                guard.extend(batch.service_events);
            }
            true
        })
        .expect("subscribe bob events");

        let typing_payload = br#"{"typing":true}"#.to_vec();
        let delivered_event = poll_until(
            Duration::from_secs(15),
            || {
                let b_user = b_init.user_hex.clone();
                let a_mc_id = alice_mc.connection_id.clone();
                let b_mc_id = bob_mc.connection_id.clone();
                let payload = typing_payload.clone();
                let captured = Arc::clone(&received_service_events);
                async move {
                    let existing = captured.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| e.pid == bob_chat.pid && e.connection_id == b_mc_id)
                            .cloned()
                    });
                    if existing.is_some() {
                        return existing;
                    }
                    let _ = host::srv_call(
                        alice,
                        alice_chat.pid,
                        a_mc_id,
                        "send".to_owned(),
                        json!({
                            "recipientUserHexes": [b_user],
                            "channel": "chat.typing"
                        })
                        .to_string(),
                        Some(payload),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    captured.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| e.pid == bob_chat.pid && e.connection_id == b_mc_id)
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

        assert_eq!(delivered_event.pid, bob_chat.pid);
        assert_eq!(delivered_event.connection_id, bob_mc.connection_id);
        assert_eq!(delivered_event.service_id, CAP_MEMBER_CHANNEL);
        assert_eq!(delivered_event.binary_payload, Some(typing_payload));
        let ev_meta: Value =
            serde_json::from_str(&delivered_event.event_json).expect("parse event_json");
        assert_eq!(ev_meta["appId"], PKG_CHAT);
        assert_eq!(ev_meta["channel"], "chat.typing");
        assert_eq!(ev_meta["senderUserHex"], a_init.user_hex);

        // Verify Bob's non-member-channel connection never received member-channel events.
        {
            let guard = received_service_events.lock().expect("lock service events");
            assert!(
                guard
                    .iter()
                    .all(|e| e.connection_id != bob_conv.connection_id),
                "conversations connection must not receive member-channel events"
            );
        }

        // Disconnect removes that handle; proc_kill removes all remaining handles for that PID.
        host::srv_disconnect(alice, alice_chat.pid, alice_mc.connection_id.clone())
            .await
            .expect("disconnect alice_mc");
        let after_disconnect = host::srv_call(
            alice,
            alice_chat.pid,
            alice_mc.connection_id,
            "send".to_owned(),
            json!({
                "recipientUserHexes": [b_init.user_hex],
                "channel": "chat.typing"
            })
            .to_string(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(after_disconnect.code, ClientErrorCode::NotFound);

        host::proc_kill(alice, alice_chat.pid)
            .await
            .expect("kill alice_chat");
        let after_kill = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id,
            "list".to_owned(),
            "{}".to_owned(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(after_kill.code, ClientErrorCode::NotFound);

        host::close_node(bob).await.expect("close bob");
        host::close_node(alice).await.expect("close alice");
    });
}

fn count_bin_files(root: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut total = 0_usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            total += count_bin_files(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("bin") {
            total += 1;
        }
    }
    total
}

#[test]
fn service_bus_blind_mailbox_offline_reliable_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("srv-blind");
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let c_dir = root.0.join("charlie");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();
        let c_key = c_dir.join("store.key").to_string_lossy().into_owned();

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
        let _c_init = host::init_node(
            c_dir.to_string_lossy().into_owned(),
            Some(c_key.clone()),
            Some(root.0.join("charlie.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init charlie");

        let alice = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key.clone()),
            None,
            true,
        )
        .await
        .expect("open alice");
        let bob = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key.clone()),
            None,
            true,
        )
        .await
        .expect("open bob");
        let charlie = host::open_node(
            c_dir.to_string_lossy().into_owned(),
            Some(c_key),
            None,
            true,
        )
        .await
        .expect("open charlie");

        let space = host::create_space(charlie, "Blind Service Space".to_owned())
            .await
            .expect("create space on charlie");

        let inv_a = host::create_space_invitation(
            charlie,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(a_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("invite alice");
        host::claim_invitation(alice, inv_a.bundle_hex)
            .await
            .expect("alice claim");

        let inv_b = host::create_space_invitation(
            charlie,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(b_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("invite bob");
        host::claim_invitation(bob, inv_b.bundle_hex)
            .await
            .expect("bob claim");

        // Wait until all 3 nodes converge on the 3-member Space.
        poll_until(
            Duration::from_secs(20),
            || async {
                let a_mem = host::domain_members(alice, space.domain_hex.clone())
                    .await
                    .ok()?;
                let b_mem = host::domain_members(bob, space.domain_hex.clone())
                    .await
                    .ok()?;
                let c_mem = host::domain_members(charlie, space.domain_hex.clone())
                    .await
                    .ok()?;
                let a_dir_ok = host::list_directory(alice, space.space_hex.clone(), Vec::new())
                    .await
                    .is_ok();
                let b_dir_ok = host::list_directory(bob, space.space_hex.clone(), Vec::new())
                    .await
                    .is_ok();
                (a_mem.len() == 3 && b_mem.len() == 3 && c_mem.len() == 3 && a_dir_ok && b_dir_ok)
                    .then_some(())
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                    let _ = host::trigger_sync(charlie).await;
                })
            },
        )
        .await;

        let alice_bind_addr = host::node_status(alice)
            .await
            .expect("alice status")
            .addrs
            .into_iter()
            .next()
            .expect("alice bind addr");
        let bob_bind_addr = host::node_status(bob)
            .await
            .expect("bob status")
            .addrs
            .into_iter()
            .next()
            .expect("bob bind addr");

        // Take Bob offline BEFORE Alice creates the DM, >4MiB attachment, and reliable app publish.
        host::close_node(bob).await.expect("close bob");

        let alice_desk = host::proc_spawn_desktop(
            alice,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn alice desk");
        let alice_chat = host::proc_spawn_app(alice, alice_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn alice chat");
        let alice_conv = host::srv_connect(
            alice,
            alice_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice conv");
        let alice_mc = host::srv_connect(
            alice,
            alice_chat.pid,
            CAP_MEMBER_CHANNEL.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice mc");

        let dm_res = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "createPrivate".to_owned(),
            json!({
                "kind": "Dm",
                "participantUserHexes": [b_init.user_hex]
            })
            .to_string(),
            None,
        )
        .await
        .expect("alice createPrivate");
        let dm_json: Value = serde_json::from_str(&dm_res.result_json).expect("dm json");
        assert_eq!(dm_json["inviteFilePath"], Value::String(String::new()));
        assert_eq!(dm_json["inviteDeliveryStatus"], "CustodianStored");
        assert_eq!(
            dm_json["conversation"]["inviteDeliveryStatus"],
            "CustodianStored"
        );
        let dm_id = dm_json["conversation"]["conversationId"]
            .as_str()
            .expect("dm id")
            .to_owned();

        // Refreshing conversation list while Bob is still offline must NOT upgrade
        // a custody-only invite to Delivered.
        let list_while_offline = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "list".to_owned(),
            "{}".to_owned(),
            None,
        )
        .await
        .expect("alice list while bob offline");
        let offline_convs: Vec<Value> =
            serde_json::from_str(&list_while_offline.result_json).expect("offline convs");
        let dm_summary_offline = offline_convs
            .iter()
            .find(|c| c["conversationId"] == dm_id)
            .expect("dm in list");
        assert_eq!(
            dm_summary_offline["inviteDeliveryStatus"],
            "CustodianStored"
        );

        let offline_bytes: Vec<u8> = (0..(256 * 1024 + 77))
            .map(|i| u8::try_from((i * 13 + 9) % 251).expect("byte"))
            .collect();
        let begin_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentBegin".to_owned(),
            json!({
                "conversationId": dm_id,
                "name": "offline.bin",
                "totalSize": offline_bytes.len()
            })
            .to_string(),
            None,
        )
        .await
        .expect("begin offline attachment");
        let begin_json: Value = serde_json::from_str(&begin_call.result_json).expect("begin json");
        let upload_id = begin_json["uploadId"]
            .as_str()
            .expect("uploadId")
            .to_owned();
        let split = 160 * 1024;
        let _ = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentChunk".to_owned(),
            json!({ "uploadId": upload_id, "offset": 0 }).to_string(),
            Some(offline_bytes[..split].to_vec()),
        )
        .await
        .expect("upload chunk 1");
        let _ = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentChunk".to_owned(),
            json!({ "uploadId": upload_id, "offset": split }).to_string(),
            Some(offline_bytes[split..].to_vec()),
        )
        .await
        .expect("upload chunk 2");
        let commit_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentCommit".to_owned(),
            json!({ "uploadId": upload_id }).to_string(),
            None,
        )
        .await
        .expect("commit offline attachment");
        let commit_json: Value =
            serde_json::from_str(&commit_call.result_json).expect("commit json");
        let uploaded_att_hex = commit_json["resourceHex"]
            .as_str()
            .expect("resourceHex")
            .to_owned();

        let msg_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": dm_id,
                "clientMessageId": "srv-offline-1",
                "body": "offline attachment from alice",
                "attachments": [{
                    "resourceHex": uploaded_att_hex,
                    "name": "offline.bin"
                }]
            })
            .to_string(),
            None,
        )
        .await
        .expect("alice sendMessage");
        let msg_json: Value = serde_json::from_str(&msg_call.result_json).expect("msg json");
        assert_eq!(msg_json["message"]["deliveryStatus"], "CustodianStored");

        let app_payload = b"offline-app-reliable-payload".to_vec();
        let pub_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_mc.connection_id.clone(),
            "publish".to_owned(),
            json!({
                "recipientUserHexes": [b_init.user_hex],
                "topic": "app.sync",
                "mode": "reliable"
            })
            .to_string(),
            Some(app_payload.clone()),
        )
        .await
        .expect("alice publish reliable");
        let pub_json: Value = serde_json::from_str(&pub_call.result_json).expect("pub json");
        assert_eq!(pub_json["deliveredDirect"], 0);
        assert!(pub_json["storedCustodians"].as_u64().unwrap_or(0) >= 1);

        let charlie_mb = c_dir.join("blind_mailbox");
        assert!(count_bin_files(&charlie_mb.join("env")) >= 3);

        // Shut down Alice completely before Bob returns online.
        host::close_node(alice).await.expect("close alice");

        let bob2 = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            Some(bob_bind_addr),
            true,
        )
        .await
        .expect("reopen bob");

        let bob_desk = host::proc_spawn_desktop(
            bob2,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn bob2 desk");
        let bob_chat = host::proc_spawn_app(bob2, bob_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn bob2 chat");
        let bob_conv = host::srv_connect(
            bob2,
            bob_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob2 conv");
        let bob_mc = host::srv_connect(
            bob2,
            bob_chat.pid,
            CAP_MEMBER_CHANNEL.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob2 mc");

        let received_events: Arc<Mutex<Vec<ServiceEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&received_events);
        host::subscribe_events(bob2, 0, move |batch| {
            if !batch.service_events.is_empty()
                && let Ok(mut guard) = captured.lock()
            {
                guard.extend(batch.service_events);
            }
            true
        })
        .expect("subscribe bob2");

        let bob_msgs: Vec<Value> = poll_until(
            Duration::from_secs(20),
            || async {
                let list = host::srv_call(
                    bob2,
                    bob_chat.pid,
                    bob_conv.connection_id.clone(),
                    "list".to_owned(),
                    "{}".to_owned(),
                    None,
                )
                .await
                .ok()?;
                let convs: Vec<Value> = serde_json::from_str(&list.result_json).ok()?;
                if !convs.iter().any(|c| c["conversationId"] == dm_id) {
                    return None;
                }
                let msgs_call = host::srv_call(
                    bob2,
                    bob_chat.pid,
                    bob_conv.connection_id.clone(),
                    "listMessages".to_owned(),
                    json!({ "conversationId": dm_id }).to_string(),
                    None,
                )
                .await
                .ok()?;
                let msgs: Vec<Value> = serde_json::from_str(&msgs_call.result_json).ok()?;
                (!msgs.is_empty()).then_some(msgs)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(bob2).await;
                    let _ = host::trigger_sync(charlie).await;
                })
            },
        )
        .await;

        assert_eq!(bob_msgs.len(), 1);
        assert_eq!(bob_msgs[0]["body"], "offline attachment from alice");
        let att_hex = bob_msgs[0]["attachments"][0]["resourceHex"]
            .as_str()
            .expect("att hex")
            .to_owned();
        let mut downloaded = Vec::new();
        let mut range_offset = 0_u64;
        loop {
            let att_range = host::srv_call(
                bob2,
                bob_chat.pid,
                bob_conv.connection_id.clone(),
                "readAttachmentRange".to_owned(),
                json!({
                    "conversationId": dm_id,
                    "resourceHex": att_hex,
                    "offset": range_offset,
                    "len": 131_072
                })
                .to_string(),
                None,
            )
            .await
            .expect("read offline attachment range");
            assert_eq!(att_range.binary_key.as_deref(), Some("data"));
            let meta: Value = serde_json::from_str(&att_range.result_json).expect("range meta");
            assert_eq!(meta["totalSize"].as_u64(), Some(offline_bytes.len() as u64));
            let chunk = att_range.binary_payload.unwrap_or_default();
            downloaded.extend_from_slice(&chunk);
            range_offset += chunk.len() as u64;
            if meta["eof"] == Value::Bool(true) {
                break;
            }
        }
        assert_eq!(downloaded, offline_bytes);

        let app_ev = poll_until(
            Duration::from_secs(10),
            || {
                let captured = Arc::clone(&received_events);
                let mc_id = bob_mc.connection_id.clone();
                async move {
                    captured.lock().ok().and_then(|g| {
                        g.iter()
                            .find(|e| e.pid == bob_chat.pid && e.connection_id == mc_id)
                            .cloned()
                    })
                }
            },
            || Box::pin(async {}),
        )
        .await;
        assert_eq!(app_ev.service_id, CAP_MEMBER_CHANNEL);
        assert_eq!(app_ev.binary_payload, Some(app_payload));
        let ev_meta: Value = serde_json::from_str(&app_ev.event_json).expect("ev json");
        assert_eq!(ev_meta["appId"], PKG_CHAT);
        assert_eq!(ev_meta["channel"], "app.sync");
        assert_eq!(ev_meta["senderUserHex"], a_init.user_hex);

        // Parent space never has /.chat/invites.
        if let Ok(entries) =
            host::list_directory(charlie, space.space_hex.clone(), vec![".chat".to_owned()]).await
        {
            assert!(!entries.iter().any(|e| e.name == "invites"));
        }

        // Bob marks the pulled message read while Alice is still offline.
        let read_res = host::srv_call(
            bob2,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "markRead".to_owned(),
            json!({
                "conversationId": dm_id,
                "upToMessageId": "srv-offline-1",
                "upToSentAtMs": bob_msgs[0]["sentAtMs"]
            })
            .to_string(),
            None,
        )
        .await
        .expect("bob2 markRead");
        let read_json: Value =
            serde_json::from_str(&read_res.result_json).expect("parse bob2 read");
        assert_eq!(read_json["deliveredDirect"], 0);
        assert!(read_json["storedCustodians"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(read_json["broadcast"], Value::Bool(true));

        // Wait until both background Delivered receipt (+1) and Read receipt (+1) hit Charlie's custodian store.
        poll_until(
            Duration::from_secs(10),
            || async { (count_bin_files(&charlie_mb.join("env")) >= 5).then_some(()) },
            || Box::pin(async {}),
        )
        .await;

        host::close_node(bob2).await.expect("close bob2");

        // Reopen Alice while Bob is offline; Alice pulls Bob's Read & Delivered receipts from Charlie.
        let alice2 = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key),
            Some(alice_bind_addr),
            true,
        )
        .await
        .expect("reopen alice");
        let alice2_desk = host::proc_spawn_desktop(
            alice2,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn alice2 desk");
        let alice2_chat = host::proc_spawn_app(alice2, alice2_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn alice2 chat");
        let alice2_conv = host::srv_connect(
            alice2,
            alice2_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice2 conv");

        let (alice_receipts, alice_msgs) = poll_until(
            Duration::from_secs(20),
            || async {
                let r_call = host::srv_call(
                    alice2,
                    alice2_chat.pid,
                    alice2_conv.connection_id.clone(),
                    "receipts".to_owned(),
                    json!({ "conversationId": dm_id }).to_string(),
                    None,
                )
                .await
                .ok()?;
                let r_json: Value = serde_json::from_str(&r_call.result_json).ok()?;
                let has_read = r_json["read"].as_array()?.iter().any(|e| {
                    e["userHex"] == b_init.user_hex && e["upToMessageId"] == "srv-offline-1"
                });
                let has_delivered = r_json["delivered"].as_array()?.iter().any(|e| {
                    e["userHex"] == b_init.user_hex && e["upToMessageId"] == "srv-offline-1"
                });
                if !(has_read && has_delivered) {
                    return None;
                }
                let m_call = host::srv_call(
                    alice2,
                    alice2_chat.pid,
                    alice2_conv.connection_id.clone(),
                    "listMessages".to_owned(),
                    json!({ "conversationId": dm_id }).to_string(),
                    None,
                )
                .await
                .ok()?;
                let msgs: Vec<Value> = serde_json::from_str(&m_call.result_json).ok()?;
                let delivered_ok = msgs.len() == 1
                    && msgs[0]["messageId"] == "srv-offline-1"
                    && msgs[0]["deliveryStatus"] == "Delivered";
                delivered_ok.then_some((r_json, msgs))
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice2).await;
                    let _ = host::trigger_sync(charlie).await;
                })
            },
        )
        .await;
        assert_eq!(alice_msgs.len(), 1);
        assert!(
            alice_receipts["read"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );

        host::close_node(alice2).await.expect("close alice2");
        host::close_node(charlie).await.expect("close charlie");
    });
}

#[test]
fn service_bus_two_party_offline_invite_pending_and_dedup_retry_flush_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("srv-2party-outbox");
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();

        let _a_init = host::init_node(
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
            Some(b_key.clone()),
            None,
            true,
        )
        .await
        .expect("open bob");

        let space = host::create_space(alice, "Two Party Chat Space".to_owned())
            .await
            .expect("create space");
        let inv_b = host::create_space_invitation(
            alice,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(b_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("invite bob");
        host::claim_invitation(bob, inv_b.bundle_hex)
            .await
            .expect("bob claim");

        poll_until(
            Duration::from_secs(15),
            || async {
                let a_mem = host::domain_members(alice, space.domain_hex.clone())
                    .await
                    .ok()?;
                let b_mem = host::domain_members(bob, space.domain_hex.clone())
                    .await
                    .ok()?;
                (a_mem.len() == 2 && b_mem.len() == 2).then_some(())
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        let bob_bind_addr = host::node_status(bob)
            .await
            .expect("bob status")
            .addrs
            .into_iter()
            .next()
            .expect("bob bind addr");

        // Bob goes offline in a 2-person Space (zero custodians available).
        host::close_node(bob).await.expect("close bob");

        let alice_desk = host::proc_spawn_desktop(
            alice,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn alice desk");
        let alice_chat = host::proc_spawn_app(alice, alice_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn alice chat");
        let alice_conv = host::srv_connect(
            alice,
            alice_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice conv");

        // createPrivate must honestly report inviteDeliveryStatus == "Pending".
        let dm_res = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "createPrivate".to_owned(),
            json!({
                "kind": "Dm",
                "participantUserHexes": [b_init.user_hex]
            })
            .to_string(),
            None,
        )
        .await
        .expect("create offline DM");
        let dm_json: Value = serde_json::from_str(&dm_res.result_json).expect("parse dm");
        let dm_id = dm_json["conversation"]["conversationId"]
            .as_str()
            .expect("dm id")
            .to_owned();
        assert_eq!(dm_json["inviteDeliveryStatus"], "Pending");
        assert_eq!(dm_json["conversation"]["inviteDeliveryStatus"], "Pending");

        // sendMessage while Bob is offline queues durably and reports Pending.
        let send1 = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": dm_id,
                "clientMessageId": "offline-dedup-1",
                "body": "queued in outbox"
            })
            .to_string(),
            None,
        )
        .await
        .expect("send offline message");
        let send1_json: Value = serde_json::from_str(&send1.result_json).expect("parse send1");
        assert_eq!(send1_json["deduplicated"], Value::Bool(false));
        assert_eq!(send1_json["message"]["deliveryStatus"], "Pending");

        // Reopen Bob on the same address so Alice can reach Bob again.
        let bob2 = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            Some(bob_bind_addr),
            true,
        )
        .await
        .expect("reopen bob");
        let bob2_desk = host::proc_spawn_desktop(
            bob2,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn bob2 desk");
        let bob2_chat = host::proc_spawn_app(bob2, bob2_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn bob2 chat");
        let bob2_conv = host::srv_connect(
            bob2,
            bob2_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob2 conv");

        // Deduplicated retry with same clientMessageId actively flushes pending blind outbox!
        let retry = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": dm_id,
                "clientMessageId": "offline-dedup-1",
                "body": "queued in outbox"
            })
            .to_string(),
            None,
        )
        .await
        .expect("retry send offline message");
        let retry_json: Value = serde_json::from_str(&retry.result_json).expect("parse retry");
        assert_eq!(retry_json["deduplicated"], Value::Bool(true));

        let bob_msgs: Vec<Value> = poll_until(
            Duration::from_secs(20),
            || async {
                let list_call = host::srv_call(
                    bob2,
                    bob2_chat.pid,
                    bob2_conv.connection_id.clone(),
                    "list".to_owned(),
                    "{}".to_owned(),
                    None,
                )
                .await
                .ok()?;
                let convs: Vec<Value> = serde_json::from_str(&list_call.result_json).ok()?;
                if !convs.iter().any(|c| c["conversationId"] == dm_id) {
                    return None;
                }
                let m_call = host::srv_call(
                    bob2,
                    bob2_chat.pid,
                    bob2_conv.connection_id.clone(),
                    "listMessages".to_owned(),
                    json!({ "conversationId": dm_id }).to_string(),
                    None,
                )
                .await
                .ok()?;
                let msgs: Vec<Value> = serde_json::from_str(&m_call.result_json).ok()?;
                (!msgs.is_empty()).then_some(msgs)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob2).await;
                })
            },
        )
        .await;
        assert_eq!(bob_msgs.len(), 1);
        assert_eq!(bob_msgs[0]["messageId"], "offline-dedup-1");
        assert_eq!(bob_msgs[0]["body"], "queued in outbox");

        // Alice's conversation list now reports inviteDeliveryStatus == "Delivered" and message Delivered.
        poll_until(
            Duration::from_secs(10),
            || async {
                let l_call = host::srv_call(
                    alice,
                    alice_chat.pid,
                    alice_conv.connection_id.clone(),
                    "list".to_owned(),
                    "{}".to_owned(),
                    None,
                )
                .await
                .ok()?;
                let convs: Vec<Value> = serde_json::from_str(&l_call.result_json).ok()?;
                let invite_ok = convs.iter().any(|c| {
                    c["conversationId"] == dm_id && c["inviteDeliveryStatus"] == "Delivered"
                });
                let m_call = host::srv_call(
                    alice,
                    alice_chat.pid,
                    alice_conv.connection_id.clone(),
                    "listMessages".to_owned(),
                    json!({ "conversationId": dm_id }).to_string(),
                    None,
                )
                .await
                .ok()?;
                let msgs: Vec<Value> = serde_json::from_str(&m_call.result_json).ok()?;
                let msg_ok = msgs.iter().any(|m| {
                    m["messageId"] == "offline-dedup-1" && m["deliveryStatus"] == "Delivered"
                });
                (invite_ok && msg_ok).then_some(())
            },
            || Box::pin(async {}),
        )
        .await;

        host::close_node(bob2).await.expect("close bob2");
        host::close_node(alice).await.expect("close alice");
    });
}
