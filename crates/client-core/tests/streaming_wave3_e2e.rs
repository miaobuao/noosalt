#![cfg(not(target_arch = "wasm32"))]

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use client_core::host;
use client_core::{ClientErrorCode, MemberRole, TargetKindInfo};
use serde_json::{Value, json};
use space_apps::{CAP_CONVERSATIONS, PKG_CHAT, PKG_FILES};

static WAVE3_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = WAVE3_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "client-core-wave3-e2e-{}-{tag}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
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
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("condition timed out after {timeout:?}");
}

#[test]
fn streaming_attachment_multi_chunk_zero_byte_empty_body_range_reads_and_list_limits() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("att");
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
            Some(b_key),
            None,
            true,
        )
        .await
        .expect("open bob");

        let space = host::create_space(alice, "Wave3Chat".to_owned())
            .await
            .expect("create space");
        let inv = host::create_space_invitation(
            alice,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(b_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("invite bob");
        host::claim_invitation(bob, inv.bundle_hex)
            .await
            .expect("claim bob");

        poll_until(
            Duration::from_secs(15),
            || async {
                let a = host::domain_members(alice, space.domain_hex.clone())
                    .await
                    .ok()?;
                let b = host::domain_members(bob, space.domain_hex.clone())
                    .await
                    .ok()?;
                (a.len() == 2 && b.len() == 2).then_some(())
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
        .expect("alice desk");
        let alice_chat = host::proc_spawn_app(alice, alice_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("alice chat");
        let bob_desk =
            host::proc_spawn_desktop(bob, space.space_hex.clone(), TargetKindInfo::SpaceGraphical)
                .await
                .expect("bob desk");
        let bob_chat = host::proc_spawn_app(bob, bob_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("bob chat");

        let alice_conv = host::srv_connect(
            alice,
            alice_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("alice conv");
        let bob_conv = host::srv_connect(
            bob,
            bob_chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("bob conv");

        // Create DM so we can verify summary omits legacy fields on both Channel and Private.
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
        let dm_json: Value = serde_json::from_str(&dm_res.result_json).expect("dm json");
        let dm_id = dm_json["conversation"]["conversationId"]
            .as_str()
            .expect("dm id")
            .to_owned();

        let list_res = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "list".to_owned(),
            "{}".to_owned(),
            None,
        )
        .await
        .expect("list conversations");
        let convs: Vec<Value> = serde_json::from_str(&list_res.result_json).expect("convs json");
        assert!(
            convs
                .iter()
                .any(|c| c["conversationId"] == "channel:general")
        );
        assert!(convs.iter().any(|c| c["conversationId"] == dm_id));
        for conv in &convs {
            let obj = conv.as_object().expect("summary object");
            assert!(
                !obj.contains_key("messagesLogHex"),
                "ConversationSummary must omit messagesLogHex: {conv}"
            );
            assert!(
                !obj.contains_key("attachmentsDirHex"),
                "ConversationSummary must omit attachmentsDirHex: {conv}"
            );
        }

        // Completely empty sendMessage (blank body + no attachments) must fail.
        let empty_err = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": "channel:general",
                "clientMessageId": "empty-rejected",
                "body": "   "
            })
            .to_string(),
            None,
        )
        .await
        .expect_err("empty body with no attachments must fail");
        assert_eq!(empty_err.code, ClientErrorCode::InvalidInput);

        // 1. Multi-chunk (> 4 MiB) upload in #general, sent with empty body "".
        let large_len: usize = 5 * 1024 * 1024 + 123;
        let large_bytes: Vec<u8> = (0..large_len)
            .map(|i| u8::try_from((i * 19 + 5) % 251).expect("byte"))
            .collect();
        let begin_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentBegin".to_owned(),
            json!({
                "conversationId": "channel:general",
                "name": "large-movie.bin",
                "totalSize": large_len
            })
            .to_string(),
            None,
        )
        .await
        .expect("begin large attachment");
        let begin_json: Value = serde_json::from_str(&begin_call.result_json).expect("begin json");
        assert_eq!(begin_json["maxChunkBytes"], 4 * 1024 * 1024);
        assert_eq!(begin_json["chunkBytesHint"], 2 * 1024 * 1024);
        let large_upload_id = begin_json["uploadId"]
            .as_str()
            .expect("uploadId")
            .to_owned();

        let mut off = 0_usize;
        for chunk in large_bytes.chunks(2 * 1024 * 1024) {
            let ack = host::srv_call(
                alice,
                alice_chat.pid,
                alice_conv.connection_id.clone(),
                "uploadAttachmentChunk".to_owned(),
                json!({
                    "uploadId": large_upload_id,
                    "offset": off
                })
                .to_string(),
                Some(chunk.to_vec()),
            )
            .await
            .expect("upload chunk");
            off += chunk.len();
            let ack_json: Value = serde_json::from_str(&ack.result_json).expect("ack json");
            assert_eq!(ack_json["receivedBytes"], off as u64);
        }
        let commit_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentCommit".to_owned(),
            json!({ "uploadId": large_upload_id }).to_string(),
            None,
        )
        .await
        .expect("commit large attachment");
        let commit_json: Value =
            serde_json::from_str(&commit_call.result_json).expect("commit json");
        assert_eq!(commit_json["size"], large_len as u64);
        let large_res_hex = commit_json["resourceHex"]
            .as_str()
            .expect("large resourceHex")
            .to_owned();

        let empty_body_send = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": "channel:general",
                "clientMessageId": "msg-large-empty-body",
                "body": "",
                "attachments": [{
                    "resourceHex": large_res_hex,
                    "name": "large-movie.bin"
                }]
            })
            .to_string(),
            None,
        )
        .await
        .expect("empty body with attachment succeeds");
        let empty_body_json: Value =
            serde_json::from_str(&empty_body_send.result_json).expect("send json");
        assert_eq!(empty_body_json["message"]["body"], "");
        assert_eq!(
            empty_body_json["message"]["attachments"][0]["size"],
            large_len as u64
        );

        // 2. 0-byte streaming attachment upload & empty-body send.
        let zero_begin = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentBegin".to_owned(),
            json!({
                "conversationId": "channel:general",
                "name": "empty.txt",
                "totalSize": 0
            })
            .to_string(),
            None,
        )
        .await
        .expect("begin 0-byte upload");
        let zero_begin_json: Value =
            serde_json::from_str(&zero_begin.result_json).expect("zero begin json");
        let zero_upload_id = zero_begin_json["uploadId"]
            .as_str()
            .expect("zero uploadId")
            .to_owned();
        let zero_commit = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentCommit".to_owned(),
            json!({ "uploadId": zero_upload_id }).to_string(),
            None,
        )
        .await
        .expect("commit 0-byte upload");
        let zero_commit_json: Value =
            serde_json::from_str(&zero_commit.result_json).expect("zero commit json");
        assert_eq!(zero_commit_json["size"], 0);
        let zero_res_hex = zero_commit_json["resourceHex"]
            .as_str()
            .expect("zero resourceHex")
            .to_owned();
        let _ = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "sendMessage".to_owned(),
            json!({
                "conversationId": "channel:general",
                "clientMessageId": "msg-zero-empty-body",
                "body": "",
                "attachments": [{
                    "resourceHex": zero_res_hex,
                    "name": "empty.txt"
                }]
            })
            .to_string(),
            None,
        )
        .await
        .expect("send 0-byte attachment with empty body");

        // 3. uploadAttachmentAbort invalidates the session.
        let abort_begin = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentBegin".to_owned(),
            json!({
                "conversationId": "channel:general",
                "name": "aborted.bin"
            })
            .to_string(),
            None,
        )
        .await
        .expect("begin aborted upload");
        let abort_id = serde_json::from_str::<Value>(&abort_begin.result_json)
            .expect("abort begin json")["uploadId"]
            .as_str()
            .expect("abort uploadId")
            .to_owned();
        let _ = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentAbort".to_owned(),
            json!({ "uploadId": abort_id }).to_string(),
            None,
        )
        .await
        .expect("abort attachment upload");
        let after_abort_err = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "uploadAttachmentCommit".to_owned(),
            json!({ "uploadId": abort_id }).to_string(),
            None,
        )
        .await
        .expect_err("commit after abort must fail");
        assert_eq!(after_abort_err.code, ClientErrorCode::NotFound);

        // 4. Bob reads large attachment & 0-byte attachment on-demand via readAttachmentRange.
        let bob_msgs: Vec<Value> = poll_until(
            Duration::from_secs(20),
            || async {
                let res = host::srv_call(
                    bob,
                    bob_chat.pid,
                    bob_conv.connection_id.clone(),
                    "listMessages".to_owned(),
                    json!({ "conversationId": "channel:general" }).to_string(),
                    None,
                )
                .await
                .ok()?;
                let msgs: Vec<Value> = serde_json::from_str(&res.result_json).ok()?;
                (msgs.len() >= 2).then_some(msgs)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        assert!(
            bob_msgs
                .iter()
                .any(|m| m["messageId"] == "msg-large-empty-body")
        );

        let mut downloaded = Vec::new();
        let mut cursor = 0_u64;
        loop {
            let chunk_call = host::srv_call(
                bob,
                bob_chat.pid,
                bob_conv.connection_id.clone(),
                "readAttachmentRange".to_owned(),
                json!({
                    "conversationId": "channel:general",
                    "resourceHex": large_res_hex,
                    "offset": cursor,
                    "len": 2 * 1024 * 1024
                })
                .to_string(),
                None,
            )
            .await
            .expect("bob readAttachmentRange");
            assert_eq!(chunk_call.binary_key.as_deref(), Some("data"));
            let meta: Value = serde_json::from_str(&chunk_call.result_json).expect("range meta");
            assert_eq!(meta["offset"], cursor);
            assert_eq!(meta["totalSize"], large_len as u64);
            let bytes = chunk_call.binary_payload.unwrap_or_default();
            downloaded.extend_from_slice(&bytes);
            cursor += bytes.len() as u64;
            if meta["eof"] == Value::Bool(true) {
                break;
            }
        }
        assert_eq!(downloaded, large_bytes);

        // offset == totalSize -> eof: true and empty bytes; offset > totalSize -> InvalidInput.
        let eof_call = host::srv_call(
            bob,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "readAttachmentRange".to_owned(),
            json!({
                "conversationId": "channel:general",
                "resourceHex": large_res_hex,
                "offset": large_len,
                "len": 16
            })
            .to_string(),
            None,
        )
        .await
        .expect("offset == totalSize returns eof");
        assert_eq!(eof_call.binary_key.as_deref(), Some("data"));
        assert!(eof_call.binary_payload.unwrap_or_default().is_empty());
        let eof_meta: Value = serde_json::from_str(&eof_call.result_json).expect("eof meta");
        assert_eq!(eof_meta["eof"], Value::Bool(true));

        let oob_err = host::srv_call(
            bob,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "readAttachmentRange".to_owned(),
            json!({
                "conversationId": "channel:general",
                "resourceHex": large_res_hex,
                "offset": large_len + 1,
                "len": 16
            })
            .to_string(),
            None,
        )
        .await
        .expect_err("offset > totalSize must fail");
        assert_eq!(oob_err.code, ClientErrorCode::InvalidInput);

        let zero_len_err = host::srv_call(
            bob,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "readAttachmentRange".to_owned(),
            json!({
                "conversationId": "channel:general",
                "resourceHex": large_res_hex,
                "offset": 0,
                "len": 0
            })
            .to_string(),
            None,
        )
        .await
        .expect_err("len == 0 must fail");
        assert_eq!(zero_len_err.code, ClientErrorCode::InvalidInput);

        let too_large_len_err = host::srv_call(
            bob,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "readAttachmentRange".to_owned(),
            json!({
                "conversationId": "channel:general",
                "resourceHex": large_res_hex,
                "offset": 0,
                "len": 4 * 1024 * 1024 + 1
            })
            .to_string(),
            None,
        )
        .await
        .expect_err("len > 4 MiB must fail");
        assert_eq!(too_large_len_err.code, ClientErrorCode::InvalidInput);

        let zero_eof = host::srv_call(
            bob,
            bob_chat.pid,
            bob_conv.connection_id.clone(),
            "readAttachmentRange".to_owned(),
            json!({
                "conversationId": "channel:general",
                "resourceHex": zero_res_hex,
                "offset": 0,
                "len": 64
            })
            .to_string(),
            None,
        )
        .await
        .expect("0-byte attachment range read");
        assert!(zero_eof.binary_payload.unwrap_or_default().is_empty());
        let zero_meta: Value = serde_json::from_str(&zero_eof.result_json).expect("zero meta");
        assert_eq!(zero_meta["totalSize"], 0);
        assert_eq!(zero_meta["eof"], Value::Bool(true));

        // 5. Newest-first listMessages ordering + default 50 + limit + max 200 + error on 0.
        let chan_res = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "createChannel".to_owned(),
            json!({ "title": "Pagination" }).to_string(),
            None,
        )
        .await
        .expect("create channel");
        let chan_id = serde_json::from_str::<Value>(&chan_res.result_json).expect("chan json")
            ["conversationId"]
            .as_str()
            .expect("chan id")
            .to_owned();

        for i in 0..205_u32 {
            let _ = host::srv_call(
                alice,
                alice_chat.pid,
                alice_conv.connection_id.clone(),
                "sendMessage".to_owned(),
                json!({
                    "conversationId": chan_id,
                    "clientMessageId": format!("seq-{i:03}"),
                    "body": format!("message #{i:03}")
                })
                .to_string(),
                None,
            )
            .await
            .expect("send sequence msg");
        }

        let default_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "listMessages".to_owned(),
            json!({ "conversationId": chan_id }).to_string(),
            None,
        )
        .await
        .expect("list default 50");
        let default_msgs: Vec<Value> =
            serde_json::from_str(&default_call.result_json).expect("default msgs");
        assert_eq!(default_msgs.len(), 50);
        assert_eq!(default_msgs[0]["messageId"], "seq-204");
        assert_eq!(default_msgs[49]["messageId"], "seq-155");
        for pair in default_msgs.windows(2) {
            let a_ts = pair[0]["sentAtMs"].as_u64().expect("ts");
            let b_ts = pair[1]["sentAtMs"].as_u64().expect("ts");
            let a_id = pair[0]["messageId"].as_str().expect("id");
            let b_id = pair[1]["messageId"].as_str().expect("id");
            assert!((a_ts, a_id) > (b_ts, b_id), "must be newest-first");
        }

        let limited_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "listMessages".to_owned(),
            json!({ "conversationId": chan_id, "limit": 10 }).to_string(),
            None,
        )
        .await
        .expect("list limit 10");
        let limited_msgs: Vec<Value> =
            serde_json::from_str(&limited_call.result_json).expect("limited msgs");
        assert_eq!(limited_msgs.len(), 10);
        assert_eq!(limited_msgs[0]["messageId"], "seq-204");
        assert_eq!(limited_msgs[9]["messageId"], "seq-195");

        let capped_call = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "listMessages".to_owned(),
            json!({ "conversationId": chan_id, "limit": 250 }).to_string(),
            None,
        )
        .await
        .expect("list capped 200");
        let capped_msgs: Vec<Value> =
            serde_json::from_str(&capped_call.result_json).expect("capped msgs");
        assert_eq!(capped_msgs.len(), 200);
        assert_eq!(capped_msgs[0]["messageId"], "seq-204");
        assert_eq!(capped_msgs[199]["messageId"], "seq-005");

        let zero_limit_err = host::srv_call(
            alice,
            alice_chat.pid,
            alice_conv.connection_id.clone(),
            "listMessages".to_owned(),
            json!({ "conversationId": chan_id, "limit": 0 }).to_string(),
            None,
        )
        .await
        .expect_err("limit == 0 must fail");
        assert_eq!(zero_limit_err.code, ClientErrorCode::InvalidInput);

        host::close_node(bob).await.expect("close bob");
        host::close_node(alice).await.expect("close alice");
    });
}

#[test]
fn vfs_streaming_write_save_as_and_pid_connection_cleanup_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("vfs");
        let n_dir = root.0.join("node");
        let n_key = n_dir.join("store.key").to_string_lossy().into_owned();
        let _ = host::init_node(
            n_dir.to_string_lossy().into_owned(),
            Some(n_key.clone()),
            Some(root.0.join("node.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init node");
        let node = host::open_node(
            n_dir.to_string_lossy().into_owned(),
            Some(n_key),
            None,
            false,
        )
        .await
        .expect("open node");

        let space = host::create_space(node, "StreamingVfs".to_owned())
            .await
            .expect("create space");
        let desk = host::proc_spawn_desktop(
            node,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn desk");
        let chat = host::proc_spawn_app(node, desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn chat");
        let files = host::proc_spawn_app(node, desk.pid, PKG_FILES.to_owned(), None)
            .await
            .expect("spawn files");

        // Grant /space writable to chat for Save As test, and to files for VFS write test.
        let _ = host::proc_grant_mount(node, files.pid, "/space".to_owned(), "/".to_owned(), true)
            .await
            .expect("grant /space to files");

        // 1. Multi-chunk VFS streaming write (> 4 MiB) + range readback.
        let payload_len: usize = 5 * 1024 * 1024 + 41;
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| u8::try_from((i * 23 + 3) % 251).expect("byte"))
            .collect();
        let sess = host::vfs_begin_write(
            node,
            files.pid,
            "/space/streamed.bin".to_owned(),
            None,
            Some(payload_len as u64),
        )
        .await
        .expect("vfs begin write");
        assert_eq!(sess.max_chunk_bytes, 4 * 1024 * 1024);
        assert_eq!(sess.chunk_bytes_hint, 2 * 1024 * 1024);

        // Cross-PID isolation: another PID cannot write or commit this session.
        let wrong_pid_err =
            host::vfs_write_chunk(node, chat.pid, sess.session_id.clone(), 0, b"hi".to_vec())
                .await
                .expect_err("wrong pid cannot write chunk");
        assert_eq!(wrong_pid_err.code, ClientErrorCode::PermissionDenied);

        let mut offset = 0_u64;
        for chunk in payload.chunks(2 * 1024 * 1024) {
            let ack = host::vfs_write_chunk(
                node,
                files.pid,
                sess.session_id.clone(),
                offset,
                chunk.to_vec(),
            )
            .await
            .expect("vfs write chunk");
            offset += chunk.len() as u64;
            assert_eq!(ack.received_bytes, offset);
        }
        let ver1 = host::vfs_commit_write(node, files.pid, sess.session_id)
            .await
            .expect("vfs commit write")
            .expect("space file version");

        // Read back via vfs_open + vfs_read_range.
        let handle_id = host::vfs_open(node, files.pid, "/space/streamed.bin".to_owned(), false)
            .await
            .expect("open streamed file");
        let mut read_back = Vec::new();
        let mut r_off = 0_u64;
        loop {
            let r = host::vfs_read_range(node, files.pid, handle_id, r_off, 2 * 1024 * 1024)
                .await
                .expect("read range");
            assert_eq!(r.total_size, payload_len as u64);
            read_back.extend_from_slice(&r.data);
            r_off += r.data.len() as u64;
            if r.eof {
                break;
            }
        }
        assert_eq!(read_back, payload);
        host::vfs_close(node, files.pid, handle_id)
            .await
            .expect("close handle");

        // CAS mismatch fails on stale version.
        let bad_cas = host::vfs_begin_write(
            node,
            files.pid,
            "/space/streamed.bin".to_owned(),
            Some("00".repeat(32)),
            Some(4),
        )
        .await;
        match bad_cas {
            Err(err) => assert!(matches!(
                err.code,
                ClientErrorCode::Conflict | ClientErrorCode::InvalidInput
            )),
            Ok(cas_sess) => {
                host::vfs_write_chunk(
                    node,
                    files.pid,
                    cas_sess.session_id.clone(),
                    0,
                    b"test".to_vec(),
                )
                .await
                .expect("chunk");
                let commit_err = host::vfs_commit_write(node, files.pid, cas_sess.session_id)
                    .await
                    .expect_err("stale CAS must fail");
                assert_eq!(commit_err.code, ClientErrorCode::Conflict);
            }
        }
        let _ = ver1;

        // 0-byte VFS streaming write.
        let zero_vfs =
            host::vfs_begin_write(node, files.pid, "/space/zero.bin".to_owned(), None, Some(0))
                .await
                .expect("begin 0-byte vfs write");
        let _ = host::vfs_commit_write(node, files.pid, zero_vfs.session_id)
            .await
            .expect("commit 0-byte vfs write");
        let zero_stat = host::vfs_stat(node, files.pid, "/space/zero.bin".to_owned())
            .await
            .expect("stat zero.bin");
        assert_eq!(zero_stat.size, 0);

        // Non-space /var streaming write.
        let var_sess =
            host::vfs_begin_write(node, files.pid, "/var/local.txt".to_owned(), None, Some(11))
                .await
                .expect("begin /var streaming write");
        let _ = host::vfs_write_chunk(
            node,
            files.pid,
            var_sess.session_id.clone(),
            0,
            b"hello local".to_vec(),
        )
        .await
        .expect("write /var chunk");
        assert_eq!(
            host::vfs_commit_write(node, files.pid, var_sess.session_id)
                .await
                .expect("commit /var"),
            None
        );
        assert_eq!(
            host::vfs_read(node, files.pid, "/var/local.txt".to_owned())
                .await
                .expect("read /var"),
            b"hello local"
        );

        // vfs_abort_write cleans up session and leaves no file.
        let abort_vfs = host::vfs_begin_write(
            node,
            files.pid,
            "/space/never-committed.bin".to_owned(),
            None,
            Some(4),
        )
        .await
        .expect("begin abort vfs");
        let _ = host::vfs_write_chunk(
            node,
            files.pid,
            abort_vfs.session_id.clone(),
            0,
            b"temp".to_vec(),
        )
        .await
        .expect("chunk");
        host::vfs_abort_write(node, files.pid, abort_vfs.session_id.clone())
            .await
            .expect("abort vfs");
        assert_eq!(
            host::vfs_stat(node, files.pid, "/space/never-committed.bin".to_owned())
                .await
                .expect_err("aborted file must not exist")
                .code,
            ClientErrorCode::NotFound
        );

        // Mount epoch change invalidates open VFS streaming write.
        let epoch_vfs = host::vfs_begin_write(
            node,
            files.pid,
            "/space/epoch.bin".to_owned(),
            None,
            Some(4),
        )
        .await
        .expect("begin epoch vfs");
        let _ = host::proc_revoke_mount(node, files.pid, "/space".to_owned())
            .await
            .expect("revoke /space mount");
        let epoch_err =
            host::vfs_write_chunk(node, files.pid, epoch_vfs.session_id, 0, b"dead".to_vec())
                .await
                .expect_err("revoked mount epoch must invalidate active streaming write");
        assert_eq!(epoch_err.code, ClientErrorCode::NotFound);

        // 2. Save As streaming (> 4 MiB + 0-byte + abort).
        let save_len: usize = 4 * 1024 * 1024 + 55;
        let save_bytes: Vec<u8> = (0..save_len)
            .map(|i| u8::try_from((i * 7 + 1) % 251).expect("byte"))
            .collect();
        let save_sess = host::sys_begin_save_as(
            node,
            chat.pid,
            "/".to_owned(),
            "saved-stream.bin".to_owned(),
            Some(save_len as u64),
        )
        .await
        .expect("begin save_as");
        let mut s_off = 0_u64;
        for chunk in save_bytes.chunks(2 * 1024 * 1024) {
            let _ = host::sys_write_save_as_chunk(
                node,
                chat.pid,
                save_sess.session_id.clone(),
                s_off,
                chunk.to_vec(),
            )
            .await
            .expect("save_as chunk");
            s_off += chunk.len() as u64;
        }
        let target = host::sys_commit_save_as_stream(node, chat.pid, save_sess.session_id)
            .await
            .expect("commit save_as");
        assert_eq!(target.name, "saved-stream.bin");

        let save_abort = host::sys_begin_save_as(
            node,
            chat.pid,
            "/".to_owned(),
            "aborted-save.bin".to_owned(),
            Some(3),
        )
        .await
        .expect("begin abort save_as");
        let _ = host::sys_write_save_as_chunk(
            node,
            chat.pid,
            save_abort.session_id.clone(),
            0,
            b"abc".to_vec(),
        )
        .await
        .expect("chunk");
        host::sys_abort_save_as(node, chat.pid, save_abort.session_id.clone())
            .await
            .expect("abort save_as");
        assert_eq!(
            host::sys_commit_save_as_stream(node, chat.pid, save_abort.session_id)
                .await
                .expect_err("commit after save_as abort fails")
                .code,
            ClientErrorCode::NotFound
        );

        // 3. Connection disconnect + proc_kill + lock_node cleanup for attachment, VFS write, and Save As.
        let conn1 = host::srv_connect(
            node,
            chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("conn1");
        let conn2 = host::srv_connect(
            node,
            chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("conn2");
        let _ = host::srv_call(
            node,
            chat.pid,
            conn1.connection_id.clone(),
            "list".to_owned(),
            "{}".to_owned(),
            None,
        )
        .await
        .expect("init #general");
        let u1 = host::srv_call(
            node,
            chat.pid,
            conn1.connection_id.clone(),
            "uploadAttachmentBegin".to_owned(),
            json!({ "conversationId": "channel:general", "name": "c1.bin" }).to_string(),
            None,
        )
        .await
        .expect("u1");
        let u1_id = serde_json::from_str::<Value>(&u1.result_json).expect("u1 json")["uploadId"]
            .as_str()
            .expect("u1 id")
            .to_owned();
        // Wrong connection cannot touch u1.
        let cross_conn_err = host::srv_call(
            node,
            chat.pid,
            conn2.connection_id.clone(),
            "uploadAttachmentCommit".to_owned(),
            json!({ "uploadId": u1_id }).to_string(),
            None,
        )
        .await
        .expect_err("cross connection must fail");
        assert_eq!(cross_conn_err.code, ClientErrorCode::PermissionDenied);

        // Disconnect conn1 -> u1 is cleaned up.
        host::srv_disconnect(node, chat.pid, conn1.connection_id)
            .await
            .expect("disconnect conn1");

        // Reconnect and start sessions on chat.pid, then kill chat.pid.
        let conn3 = host::srv_connect(
            node,
            chat.pid,
            CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("conn3");
        let u3 = host::srv_call(
            node,
            chat.pid,
            conn3.connection_id.clone(),
            "uploadAttachmentBegin".to_owned(),
            json!({ "conversationId": "channel:general", "name": "killed.bin" }).to_string(),
            None,
        )
        .await
        .expect("u3");
        let u3_id = serde_json::from_str::<Value>(&u3.result_json).expect("u3 json")["uploadId"]
            .as_str()
            .expect("u3 id")
            .to_owned();
        let save_killed = host::sys_begin_save_as(
            node,
            chat.pid,
            "/".to_owned(),
            "killed-save.bin".to_owned(),
            None,
        )
        .await
        .expect("begin killed save");
        let vfs_killed =
            host::vfs_begin_write(node, chat.pid, "/var/killed.bin".to_owned(), None, None)
                .await
                .expect("begin killed vfs");
        host::proc_kill(node, chat.pid).await.expect("kill chat");
        assert!(
            host::sys_commit_save_as_stream(node, chat.pid, save_killed.session_id)
                .await
                .is_err()
        );
        assert!(
            host::vfs_commit_write(node, chat.pid, vfs_killed.session_id)
                .await
                .is_err()
        );
        let _ = u3_id;

        // lock_node cleans up active sessions on desk.pid cleanly.
        let _desk_sess = host::vfs_begin_write(
            node,
            desk.pid,
            "/var/before-lock.bin".to_owned(),
            None,
            None,
        )
        .await
        .expect("begin before lock");
        let _ = host::lock_node(node).await.expect("lock node");

        host::close_node(node).await.expect("close node");
    });
}
