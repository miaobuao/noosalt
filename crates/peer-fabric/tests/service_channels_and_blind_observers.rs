//! Integration suite for single-ALPN node service channels, per-recipient notification mailboxes,
//! per-bucket BlindDrop delivery modes, scoped blind access tokens, co-located local custodian
//! observers, and external remote blind observers.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use node_substrate::hal::{AlpnId, RawNetPort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BlobChunkId, BlobCompressionPolicy, ChunkKey, DecodeError, DeviceIdentity,
    DomainControlOp, DomainControlRecordV1, DomainGenesisV1, DomainIndexKey, DomainTopology,
    EndpointId, GrantableRole, KernelError, LocalNode, ObjectNonce, PhaseSecret, SpaceId,
    UserIdentity, WireValue, derive_content_hash, derive_phase_secret_commit, seal_chunk,
};
use peer_fabric::{
    BlindAccessTokenPair, BlindAccessTokenScope, BlindAdmissionCredentialV1, BlindAdmissionError,
    BlindChunkGetResp, BlindChunkPutDecision, BlindCipherEnvelopeV1, BlindClientRoutingPolicy,
    BlindCustodianAccessPolicy, BlindDropCustodianMode, BlindDropPutReq, BlindDropPutResp,
    BlindDropStreamKind, BlindDropSubChallenge, BlindDropSubControlFrame, BlindDropSubReq,
    BlindMailboxKeys, BlindMailboxSubAuth, BlindPayloadV1, ConnectionPreambleV1,
    DEFAULT_BLIND_POW_DIFFICULTY_BITS, DedicatedBlindNodeConfig, DelegatedMailboxWatch,
    DomainGenesisSpec, DropBucketId, DropBucketRange, DropBucketWatermark, DropCursorState,
    DropEnvelopeV1, DropPutDecision, DropStreamFrame, DropSubDeliveryMode, DropSubscribeCursor,
    DropTtlMs, ExternalBlindDropEvent, ExternalBlindWatchSpec, FabricCeremonies, FabricDataPlane,
    FabricError, FabricFuture, FabricNode, MAX_BLIND_NOTIFY_HINT_BYTES,
    MAX_DROP_BUCKETS_PER_STREAM, MAX_SERVICE_CHANNEL_NAME_BYTES, MAX_SERVICE_FRAME_BYTES_CEILING,
    NodeServiceHandler, PeerCaps, ProtocolFlags, SPACEKERNEL_ALPN, ServiceChannelName,
    ServiceInboundPool, ServiceStreamContext, StorageClass, VerifiedBlindCaller,
    derive_blind_chunk_keys, derive_domain_blind_mailbox, derive_domain_notify_watch,
    derive_notify_blind_mailbox, derive_notify_drop_bucket, derive_user_blind_mailbox,
    derive_user_inbox_watch, solve_first_write_pow, verify_drop_put_ack,
};

struct TestNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    store: InMemoryRawStore,
    key_seed: [u8; 32],
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TestNode {
    fn drop(&mut self) {
        for h in &self.tasks {
            h.abort();
        }
    }
}

impl TestNode {
    async fn boot(
        hub: &InMemoryNetHub,
        user: UserIdentity,
        dev_seed: u8,
        endpoint_tag: u8,
        storage_class: StorageClass,
        env: Arc<DeterministicEnv>,
        custodian_active: bool,
    ) -> Self {
        let endpoint = EndpointId::from_bytes([endpoint_tag; 32]);
        let store = InMemoryRawStore::new();
        let key_seed = [endpoint_tag.wrapping_add(77); 32];
        let local = LocalNode::open_store(
            hub.register_endpoint(endpoint),
            Arc::new(store.clone()),
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("open local");
        let _ = local
            .initialize_identity(&user, [dev_seed; 32])
            .await
            .expect("init identity");
        let device = local.local_device().expect("local device");
        let drop_mode = if custodian_active && storage_class != StorageClass::Ephemeral {
            BlindDropCustodianMode::Active
        } else {
            BlindDropCustodianMode::Off
        };
        let fabric = FabricNode::boot_with_drop_mode(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(64 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
            drop_mode,
        )
        .await
        .expect("boot fabric");
        let tasks = fabric.spawn_handlers();
        Self {
            user,
            device,
            endpoint,
            store,
            key_seed,
            local,
            fabric,
            tasks,
        }
    }

    async fn reboot(
        &self,
        hub: &InMemoryNetHub,
        storage_class: StorageClass,
        env: Arc<DeterministicEnv>,
        custodian_active: bool,
    ) -> Self {
        let recovered = self.store.crash_and_recover();
        let local = LocalNode::boot_from_store(
            self.device.clone(),
            hub.register_endpoint(self.endpoint),
            Arc::new(recovered.clone()),
            Arc::new(InMemoryKey::from_seed(self.key_seed)),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("reboot local");
        let drop_mode = if custodian_active && storage_class != StorageClass::Ephemeral {
            BlindDropCustodianMode::Active
        } else {
            BlindDropCustodianMode::Off
        };
        let fabric = FabricNode::boot_with_drop_mode(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(64 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
            drop_mode,
        )
        .await
        .expect("reboot fabric");
        let tasks = fabric.spawn_handlers();
        Self {
            user: self.user.clone(),
            device: self.device.clone(),
            endpoint: self.endpoint,
            store: recovered,
            key_seed: self.key_seed,
            local,
            fabric,
            tasks,
        }
    }
}

fn make_mailbox_and_watch(index: u16) -> (BlindMailboxKeys, DelegatedMailboxWatch) {
    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    let mut s3 = [0u8; 32];
    s1[0..2].copy_from_slice(&index.to_be_bytes());
    s2[0..2].copy_from_slice(&index.wrapping_add(10_000).to_be_bytes());
    s3[0..2].copy_from_slice(&index.wrapping_add(20_000).to_be_bytes());
    let keys = BlindMailboxKeys::from_seeds(s1, s2, s3);
    let watch = DelegatedMailboxWatch::try_from_parts(keys.mailbox_id, keys.write_vk, s2)
        .expect("self-certifying watch");
    (keys, watch)
}

fn make_cipher_object(
    domain: AccessDomainId,
    tag: u8,
    payload_len: usize,
) -> (BlobChunkId, Vec<u8>) {
    let secret = PhaseSecret::from_bytes([0x5A; 32]);
    let index = DomainIndexKey::derive_from_phase_secret(domain, &secret);
    let plain = vec![tag.wrapping_add(2); payload_len];
    let sealed = seal_chunk(
        &index,
        &plain,
        BlobCompressionPolicy::Off,
        |_| None,
        ChunkKey::from_bytes([tag.wrapping_add(11); 32]),
        ObjectNonce::from_bytes([tag.wrapping_add(23); 24]),
    )
    .expect("seal chunk");
    let (obj_opt, _desc) = sealed.into_parts();
    let obj = obj_opt.expect("fresh cipher object");
    (obj.id(), obj.to_canonical_bytes())
}

async fn exchange_user_controls(nodes: &[&TestNode]) {
    for src in nodes {
        let ucs = src.local.all_user_controls().expect("ucs");
        for dst in nodes {
            for uc in &ucs {
                dst.local
                    .apply_user_control(uc.clone())
                    .await
                    .expect("apply uc");
            }
        }
    }
}

async fn share_domain(owner: &TestNode, peers: &[&TestNode], domain: AccessDomainId) {
    let dom = owner
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    for peer in peers {
        for dc in dom.control_records_topo() {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply dc");
            let cid = dc.control_id();
            if let Some(sec) = owner.local.domain_phase_secret(domain, cid).expect("sec") {
                peer.local
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("register secret");
            }
        }
    }
}

fn seal_hint_with_pow(keys: &BlindMailboxKeys, hint: Vec<u8>) -> BlindCipherEnvelopeV1 {
    let pow = solve_first_write_pow(
        keys.mailbox_id,
        keys.write_vk,
        DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    );
    BlindCipherEnvelopeV1::seal(keys, &BlindPayloadV1::NotifyHint(hint), pow)
        .expect("seal hint with pow")
}

async fn send_raw_drop_put(
    sender: &TestNode,
    custodian_ep: EndpointId,
    envelope: BlindCipherEnvelopeV1,
) -> BlindDropPutResp {
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = sender
        .local
        .raw_net()
        .connect(custodian_ep, alpn)
        .await
        .expect("connect");
    let stream = conn.open_bi().await.expect("open bi");
    stream
        .send_frame(Bytes::from(
            ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::Put).to_canonical_bytes(),
        ))
        .await
        .expect("preamble");
    let req = BlindDropPutReq {
        envelope: Box::new(envelope),
        ttl_ms: DropTtlMs::default_ttl(),
        credential: BlindAdmissionCredentialV1::Public,
    };
    stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send put");
    let raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv ok")
        .expect("resp frame");
    stream.close().await;
    conn.close().await;
    BlindDropPutResp::from_canonical_bytes(&raw).expect("decode put resp")
}

struct EchoAndHoldService {
    fabric_ref: Arc<FabricNode>,
    pool: ServiceInboundPool,
    configured_max_frame: usize,
    hold_open: AtomicBool,
    lock_count: AtomicUsize,
    unlock_count: AtomicUsize,
    revoked_count: AtomicUsize,
    observed_max_frame: AtomicUsize,
    oversize_errors: AtomicUsize,
}

impl NodeServiceHandler for EchoAndHoldService {
    fn inbound_pool(&self) -> ServiceInboundPool {
        self.pool
    }

    fn max_frame_bytes(&self) -> usize {
        self.configured_max_frame
    }

    fn handle_stream(&self, ctx: ServiceStreamContext) -> FabricFuture<'_, ()> {
        Box::pin(async move {
            let _keep_fabric_alive = Arc::strong_count(&self.fabric_ref);
            self.observed_max_frame
                .store(ctx.max_frame_bytes(), Ordering::Release);
            loop {
                match ctx.recv_frame().await {
                    Ok(Some(frame)) => {
                        if frame.as_ref() == b"HOLD" {
                            self.hold_open.store(true, Ordering::Release);
                            let _ = ctx.send_frame(Bytes::from_static(b"HOLDING")).await;
                            // Wait indefinitely until aborted or closed by lock/shutdown.
                            let _ = ctx.recv_frame().await;
                            break;
                        }
                        let mut reply = Vec::with_capacity(frame.len() + 5);
                        reply.extend_from_slice(b"ECHO:");
                        reply.extend_from_slice(&frame);
                        if ctx.send_frame(Bytes::from(reply)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(FabricError::Rejected(KernelError::Decode(DecodeError::LimitExceeded))) => {
                        self.oversize_errors.fetch_add(1, Ordering::AcqRel);
                        break;
                    }
                    Err(_) => break,
                }
            }
            ctx.close().await;
        })
    }

    fn on_lock(&self) {
        self.lock_count.fetch_add(1, Ordering::AcqRel);
    }

    fn on_unlock(&self) {
        self.unlock_count.fetch_add(1, Ordering::AcqRel);
    }

    fn on_access_revoked(&self) {
        self.revoked_count.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test]
async fn service_channel_validation_dispatch_frame_caps_weak_cleanup_and_sync_hooks() {
    // 1. ServiceChannelName validation & canonical ConnectionPreambleV1::Service round-trip.
    for valid in [
        "a",
        "blind-push/v1",
        "org.svc_1/a-b.2",
        &"a".repeat(MAX_SERVICE_CHANNEL_NAME_BYTES),
    ] {
        let parsed = ServiceChannelName::new(valid).expect("valid service channel name");
        assert_eq!(parsed.as_str(), valid);
        let pre = ConnectionPreambleV1::Service(parsed.clone());
        let wire = pre.to_canonical_bytes();
        assert_eq!(
            ConnectionPreambleV1::from_canonical_bytes(&wire).expect("decode preamble"),
            pre
        );
    }
    for invalid in [
        "",
        "Push/v1",
        "push v1",
        "push:v1",
        "push\nv1",
        &"a".repeat(MAX_SERVICE_CHANNEL_NAME_BYTES + 1),
    ] {
        assert!(
            ServiceChannelName::new(invalid).is_err(),
            "invalid channel name '{invalid}' must fail closed"
        );
    }

    let env = Arc::new(DeterministicEnv::new(10, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let server = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x01; 32]),
        1,
        10,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x02; 32]),
        2,
        11,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // 2. Unregistered channel closes fail-closed on inbound dispatch.
    let unreg_name = ServiceChannelName::new("unregistered/v1").expect("name");
    {
        let (conn, stream) = client
            .fabric
            .open_service_stream(server.endpoint, &unreg_name)
            .await
            .expect("open service stream");
        let res = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("unregistered channel must close promptly");
        assert!(
            matches!(res, Ok(None) | Err(_)),
            "unregistered service channel must close fail-closed, got {res:?}"
        );
        stream.close().await;
        conn.close().await;
    }

    // 3. Ceiling clamp test: handler requesting usize::MAX is clamped to MAX_SERVICE_FRAME_BYTES_CEILING.
    let ceil_name = ServiceChannelName::new("ceiling-check/v1").expect("name");
    let ceil_handler = Arc::new(EchoAndHoldService {
        fabric_ref: Arc::clone(&server.fabric),
        pool: ServiceInboundPool::ControlRpc,
        configured_max_frame: usize::MAX,
        hold_open: AtomicBool::new(false),
        lock_count: AtomicUsize::new(0),
        unlock_count: AtomicUsize::new(0),
        revoked_count: AtomicUsize::new(0),
        observed_max_frame: AtomicUsize::new(0),
        oversize_errors: AtomicUsize::new(0),
    });
    let ceil_guard = server
        .fabric
        .register_service_handler(
            ceil_name.clone(),
            Arc::downgrade(&ceil_handler) as std::sync::Weak<dyn NodeServiceHandler>,
        )
        .expect("register ceiling handler");
    {
        let (conn, stream) = client
            .fabric
            .open_service_stream(server.endpoint, &ceil_name)
            .await
            .expect("open ceiling stream");
        stream
            .send_frame(Bytes::from_static(b"ping"))
            .await
            .expect("send ping");
        let reply = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("recv reply timeout")
            .expect("recv ok")
            .expect("reply frame");
        assert_eq!(reply.as_ref(), b"ECHO:ping");
        assert_eq!(
            ceil_handler.observed_max_frame.load(Ordering::Acquire),
            MAX_SERVICE_FRAME_BYTES_CEILING
        );
        stream.close().await;
        conn.close().await;
    }
    drop(ceil_guard);

    // 4. Weak ref anti-cycle + RAII guard cleanup + duplicate rejection + tight frame cap.
    let chan_name = ServiceChannelName::new("blind-push/v1").expect("name");
    let handler = Arc::new(EchoAndHoldService {
        fabric_ref: Arc::clone(&server.fabric),
        pool: ServiceInboundPool::LongStream,
        configured_max_frame: 128,
        hold_open: AtomicBool::new(false),
        lock_count: AtomicUsize::new(0),
        unlock_count: AtomicUsize::new(0),
        revoked_count: AtomicUsize::new(0),
        observed_max_frame: AtomicUsize::new(0),
        oversize_errors: AtomicUsize::new(0),
    });
    assert_eq!(Arc::strong_count(&handler), 1);
    let guard = server
        .fabric
        .register_service_handler(
            chan_name.clone(),
            Arc::downgrade(&handler) as std::sync::Weak<dyn NodeServiceHandler>,
        )
        .expect("register handler");
    assert_eq!(
        Arc::strong_count(&handler),
        1,
        "register_service_handler must store Weak ref only (zero ref cycle)"
    );
    assert!(
        server
            .fabric
            .register_service_handler(
                chan_name.clone(),
                Arc::downgrade(&handler) as std::sync::Weak<dyn NodeServiceHandler>,
            )
            .is_err(),
        "duplicate active service registration must fail closed"
    );

    // Tight handler max_frame_bytes (128 B) rejects oversize 256-byte frame fail-closed.
    {
        let (conn, stream) = client
            .fabric
            .open_service_stream(server.endpoint, &chan_name)
            .await
            .expect("open cap test stream");
        stream
            .send_frame(Bytes::from(vec![0xAB; 256]))
            .await
            .expect("send oversize frame");
        let res = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("server must close on oversize frame");
        assert!(matches!(res, Ok(None) | Err(_)));
        stream.close().await;
        conn.close().await;
        assert_eq!(handler.oversize_errors.load(Ordering::Acquire), 1);
    }

    // 5. Synchronous on_lock(), active stream abort on lock(), synchronous on_unlock(), and on_access_revoked().
    let (hold_conn, hold_stream) = client
        .fabric
        .open_service_stream(server.endpoint, &chan_name)
        .await
        .expect("open hold stream");
    hold_stream
        .send_frame(Bytes::from_static(b"HOLD"))
        .await
        .expect("send HOLD");
    let ack = tokio::time::timeout(Duration::from_secs(2), hold_stream.recv_frame())
        .await
        .expect("recv HOLDING timeout")
        .expect("recv ok")
        .expect("HOLDING frame");
    assert_eq!(ack.as_ref(), b"HOLDING");
    assert!(handler.hold_open.load(Ordering::Acquire));

    server.fabric.lock().await.expect("lock server");
    assert_eq!(
        handler.lock_count.load(Ordering::Acquire),
        1,
        "on_lock() must fire synchronously during FabricNode::lock()"
    );
    let closed_after_lock = tokio::time::timeout(Duration::from_secs(2), hold_stream.recv_frame())
        .await
        .expect("in-flight inbound service stream must abort promptly on lock()");
    assert!(
        matches!(closed_after_lock, Ok(None) | Err(_)),
        "locked server must abort active service stream, got {closed_after_lock:?}"
    );
    hold_stream.close().await;
    hold_conn.close().await;

    server.fabric.unlock().await.expect("unlock server");
    assert_eq!(
        handler.unlock_count.load(Ordering::Acquire),
        1,
        "on_unlock() must fire synchronously during FabricNode::unlock()"
    );

    let issued = server
        .fabric
        .create_scoped_blind_access_token(
            "Push Token".to_owned(),
            None,
            BlindAccessTokenScope::PushAgent,
        )
        .await
        .expect("create token");
    let revoked_before = handler.revoked_count.load(Ordering::Acquire);
    assert!(
        server
            .fabric
            .revoke_blind_access_token(issued.info.token_id)
            .await
            .expect("revoke token")
    );
    assert!(
        handler.revoked_count.load(Ordering::Acquire) > revoked_before,
        "revoking access token must fire on_access_revoked() synchronously"
    );
    let revoked_after_token = handler.revoked_count.load(Ordering::Acquire);
    server
        .fabric
        .set_blind_custodian_access_policy(BlindCustodianAccessPolicy::WhitelistOnly);
    assert!(
        handler.revoked_count.load(Ordering::Acquire) > revoked_after_token,
        "changing access policy must fire on_access_revoked() synchronously"
    );

    // 6. Dropping handler Arc frees it cleanly (Weak breaks cycle); dropping guard allows re-registration.
    let handler_weak = Arc::downgrade(&handler);
    drop(handler);
    assert_eq!(
        handler_weak.strong_count(),
        0,
        "service handler holding Arc<FabricNode> must drop cleanly without reference cycle"
    );
    drop(guard);

    let replacement = Arc::new(EchoAndHoldService {
        fabric_ref: Arc::clone(&server.fabric),
        pool: ServiceInboundPool::ControlRpc,
        configured_max_frame: 1024,
        hold_open: AtomicBool::new(false),
        lock_count: AtomicUsize::new(0),
        unlock_count: AtomicUsize::new(0),
        revoked_count: AtomicUsize::new(0),
        observed_max_frame: AtomicUsize::new(0),
        oversize_errors: AtomicUsize::new(0),
    });
    let _guard2 = server
        .fabric
        .register_service_handler(
            chan_name,
            Arc::downgrade(&replacement) as std::sync::Weak<dyn NodeServiceHandler>,
        )
        .expect("re-register after guard drop must succeed");
}

#[tokio::test]
async fn notify_mailbox_isolation_delegated_watch_validation_and_hint_deposits() {
    let dom = AccessDomainId::from_bytes([0x41; 32]);
    let secret_a = PhaseSecret::from_bytes([0x51; 32]);
    let secret_b = PhaseSecret::from_bytes([0x52; 32]);
    let alice_id = UserIdentity::from_seed([0xA1; 32]).user_id();
    let bob_id = UserIdentity::from_seed([0xB2; 32]).user_id();

    // 1. Domain separation and per-recipient / per-phase isolation.
    let dom_mb = derive_domain_blind_mailbox(dom, &secret_a);
    let user_mb = derive_user_blind_mailbox(dom, &secret_a, alice_id);
    let notify_alice = derive_notify_blind_mailbox(dom, &secret_a, alice_id);
    let notify_bob = derive_notify_blind_mailbox(dom, &secret_a, bob_id);
    let notify_alice_rotated = derive_notify_blind_mailbox(dom, &secret_b, alice_id);

    assert_ne!(notify_alice.mailbox_id, dom_mb.mailbox_id);
    assert_ne!(notify_alice.mailbox_id, user_mb.mailbox_id);
    assert_ne!(
        notify_alice.mailbox_id, notify_bob.mailbox_id,
        "co-members in the same domain/phase must have distinct notification mailboxes"
    );
    assert_ne!(
        notify_alice.mailbox_id, notify_alice_rotated.mailbox_id,
        "phase rotation must rotate notification mailbox IDs"
    );
    assert_eq!(
        notify_alice.mailbox_id,
        derive_notify_drop_bucket(dom, &secret_a, alice_id)
    );

    // 2. DelegatedMailboxWatch self-certification, wire round-trip, redaction, and tamper rejection.
    let (watch_alice, aead_alice) = derive_domain_notify_watch(dom, &secret_a, alice_id);
    let (_watch_bob, aead_bob) = derive_domain_notify_watch(dom, &secret_a, bob_id);
    let inbox_watch_alice = derive_user_inbox_watch(dom, &secret_a, alice_id);

    assert_eq!(watch_alice.mailbox_id(), notify_alice.mailbox_id);
    assert_eq!(watch_alice.write_vk(), notify_alice.write_vk);
    assert_eq!(watch_alice.read_vk(), notify_alice.read_vk);
    assert!(watch_alice.verify_self_certifying());
    assert_eq!(inbox_watch_alice.mailbox_id(), user_mb.mailbox_id);
    assert!(inbox_watch_alice.verify_self_certifying());

    let debug_str = format!("{watch_alice:?}");
    assert!(
        debug_str.contains("[REDACTED]"),
        "DelegatedMailboxWatch Debug must redact read_sk_seed"
    );

    let wire = watch_alice.to_canonical_bytes();
    let decoded = DelegatedMailboxWatch::from_canonical_bytes(&wire).expect("decode watch");
    assert_eq!(decoded, watch_alice);

    // Forged mailbox_id in try_from_parts or corrupted wire bytes must fail closed.
    let forged_id = DropBucketId::from_bytes([0xEE; 32]);
    assert!(
        DelegatedMailboxWatch::try_from_parts(forged_id, watch_alice.write_vk(), [0x11; 32])
            .is_err()
    );
    let mut tampered = wire.clone();
    tampered[wire.len() - 1] ^= 0x01;
    assert!(
        DelegatedMailboxWatch::from_canonical_bytes(&tampered).is_err(),
        "mutated DelegatedMailboxWatch wire bytes must fail self-certification"
    );

    // 3. BlindPayloadV1::NotifyHint bounds + seal validation + open_notify_hint_ciphertext_with_key separation.
    let max_hint = vec![0x7C; MAX_BLIND_NOTIFY_HINT_BYTES];
    let payload_ok = BlindPayloadV1::NotifyHint(max_hint.clone());
    assert_eq!(
        BlindPayloadV1::from_canonical_bytes(&payload_ok.to_canonical_bytes()).expect("roundtrip"),
        payload_ok
    );
    assert!(
        BlindCipherEnvelopeV1::seal(&notify_alice, &BlindPayloadV1::NotifyHint(Vec::new()), 1)
            .is_err(),
        "seal must reject empty NotifyHint"
    );
    assert!(
        BlindCipherEnvelopeV1::seal(
            &notify_alice,
            &BlindPayloadV1::NotifyHint(vec![0x11; MAX_BLIND_NOTIFY_HINT_BYTES + 1]),
            1,
        )
        .is_err(),
        "seal must reject oversized NotifyHint"
    );
    let env_hint = BlindCipherEnvelopeV1::seal(&notify_alice, &payload_ok, 1).expect("seal hint");
    let opened_hint = BlindCipherEnvelopeV1::open_notify_hint_ciphertext_with_key(
        env_hint.mailbox_id,
        env_hint.write_vk,
        env_hint.read_vk,
        &aead_alice,
        &env_hint.ciphertext,
    )
    .expect("open with separate notify_aead_key");
    assert_eq!(opened_hint, max_hint);
    assert!(
        BlindCipherEnvelopeV1::open_notify_hint_ciphertext_with_key(
            env_hint.mailbox_id,
            env_hint.write_vk,
            env_hint.read_vk,
            &aead_bob,
            &env_hint.ciphertext,
        )
        .is_err(),
        "wrong recipient notify_aead_key must fail decryption"
    );

    // Stripped AEAD helper MUST reject non-NotifyHint payloads (e.g. DropEnvelope) so asymmetric
    // write_sig verification can never be bypassed for control/data envelopes.
    let dummy_dev = DeviceIdentity::from_seed(alice_id, [0x9A; 32]);
    let non_hint_payload = BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainControl(
        DomainControlRecordV1::sign_genesis(
            DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_id,
            },
            BTreeMap::new(),
            derive_phase_secret_commit(dom, &secret_a),
            None,
            &dummy_dev,
        ),
    )));
    let env_non_hint =
        BlindCipherEnvelopeV1::seal(&notify_alice, &non_hint_payload, 1).expect("seal non-hint");
    assert!(
        BlindCipherEnvelopeV1::open_notify_hint_ciphertext_with_key(
            env_non_hint.mailbox_id,
            env_non_hint.write_vk,
            env_non_hint.read_vk,
            &aead_alice,
            &env_non_hint.ciphertext,
        )
        .is_err(),
        "open_notify_hint_ciphertext_with_key must reject DropEnvelope payloads"
    );

    // Empty and > 1024 B NotifyHint payloads fail closed on decode.
    let mut enc_empty = node_substrate::Encoder::default();
    enc_empty.array(2);
    enc_empty.unsigned(3);
    enc_empty.bytes(&[]);
    assert!(BlindPayloadV1::from_canonical_bytes(&enc_empty.into_bytes()).is_err());

    let mut enc_over = node_substrate::Encoder::default();
    enc_over.array(2);
    enc_over.unsigned(3);
    enc_over.bytes(&vec![0x55; MAX_BLIND_NOTIFY_HINT_BYTES + 1]);
    assert!(BlindPayloadV1::from_canonical_bytes(&enc_over.into_bytes()).is_err());

    // 4. End-to-end drop_put_notify_hint, Role::can_edit enforcement, deposit_notify_hint_blind,
    //    and list_active_domain_notify_watches ordering.
    let env = Arc::new(DeterministicEnv::new(20, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xC0; 32]),
        1,
        20,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let alice = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA1; 32]),
        2,
        21,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let bob = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB2; 32]),
        3,
        22,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let carol = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xC3; 32]),
        4,
        23,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let outsider = UserIdentity::from_seed([0xD4; 32]).user_id();

    exchange_user_controls(&[&alice, &bob, &carol]).await;
    let personal_dom = SpaceId::personal(alice.user.user_id()).default_domain();
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: personal_dom,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create personal domain");
    let shared_1 = AccessDomainId::from_bytes([0x61; 32]);
    let shared_2 = AccessDomainId::from_bytes([0x62; 32]);
    let mut s1_members = BTreeMap::new();
    s1_members.insert(bob.user.user_id(), GrantableRole::Editor);
    s1_members.insert(carol.user.user_id(), GrantableRole::Viewer);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: shared_1,
            parent_domain: None,
            initial_members: s1_members,
        })
        .await
        .expect("create shared_1");
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: shared_2,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create shared_2");
    share_domain(&alice, &[&bob, &carol], shared_1).await;

    // Bob (Editor) deposits a notification hint targeting Alice -> Accepted.
    let put_ok = bob
        .fabric
        .drop_put_notify_hint(
            custodian.endpoint,
            shared_1,
            alice.user.user_id(),
            b"compact-sealed-hint".to_vec(),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("editor hint put");
    assert!(matches!(put_ok, DropPutDecision::Accepted { .. }));

    // Carol (Viewer) MUST be rejected.
    let viewer_err = carol
        .fabric
        .drop_put_notify_hint(
            custodian.endpoint,
            shared_1,
            alice.user.user_id(),
            b"viewer-hint".to_vec(),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect_err("viewer must not deposit notify hint");
    assert!(matches!(viewer_err, FabricError::Unauthorized));

    // Non-member recipient MUST be rejected; empty & > 1024 B payloads MUST be rejected.
    assert!(matches!(
        bob.fabric
            .drop_put_notify_hint(
                custodian.endpoint,
                shared_1,
                outsider,
                b"hint".to_vec(),
                DropTtlMs::default_ttl(),
            )
            .await,
        Err(FabricError::Unauthorized)
    ));
    assert!(matches!(
        bob.fabric
            .drop_put_notify_hint(
                custodian.endpoint,
                shared_1,
                alice.user.user_id(),
                Vec::new(),
                DropTtlMs::default_ttl(),
            )
            .await,
        Err(FabricError::Node(node_substrate::NodeError::Kernel(
            KernelError::Decode(DecodeError::InvalidValue)
        )))
    ));
    assert!(matches!(
        bob.fabric
            .drop_put_notify_hint(
                custodian.endpoint,
                shared_1,
                alice.user.user_id(),
                vec![0x11; MAX_BLIND_NOTIFY_HINT_BYTES + 1],
                DropTtlMs::default_ttl(),
            )
            .await,
        Err(FabricError::Node(node_substrate::NodeError::Kernel(
            KernelError::Decode(DecodeError::LimitExceeded)
        )))
    ));

    // deposit_notify_hint_blind routes through configured dedicated custodian cleanly.
    bob.fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![DedicatedBlindNodeConfig {
                endpoint: custodian.endpoint,
                addrs: Vec::new(),
                token: None,
                label: None,
            }],
            dedicated_only: true,
            auto_blind_file_max_mb: 16,
        });
    let fanout_accepted = bob
        .fabric
        .deposit_notify_hint_blind(
            shared_1,
            alice.user.user_id(),
            b"fanout-hint".to_vec(),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("deposit_notify_hint_blind");
    assert_eq!(fanout_accepted, 1);

    // list_active_domain_notify_watches orders by activity_tick descending and marks Personal accurately.
    alice
        .fabric
        .touch_domain_hot(shared_1)
        .await
        .expect("touch shared_1");
    alice
        .fabric
        .touch_domain_hot(shared_2)
        .await
        .expect("touch shared_2");
    let watches = alice
        .fabric
        .list_active_domain_notify_watches()
        .expect("list watches");
    assert_eq!(watches.len(), 3);
    assert_eq!(
        watches[0].domain, shared_2,
        "most recently touched domain must appear first"
    );
    let personal_entries: Vec<_> = watches.iter().filter(|w| w.is_personal).collect();
    assert_eq!(personal_entries.len(), 1);
    assert_eq!(personal_entries[0].domain, personal_dom);
    for entry in &watches {
        assert!(entry.notify_watch.verify_self_certifying());
        assert!(
            entry
                .user_inbox_watch
                .as_ref()
                .is_some_and(DelegatedMailboxWatch::verify_self_certifying)
        );
    }
}

#[tokio::test]
async fn per_bucket_delivery_modes_inline_threshold_inplace_switch_and_auth_binding() {
    let env = Arc::new(DeterministicEnv::new(30, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x30; 32]),
        1,
        30,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let custodian_b = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x31; 32]),
        2,
        31,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x32; 32]),
        3,
        32,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let (mb_full, _) = make_mailbox_and_watch(1);
    let (mb_notify, _) = make_mailbox_and_watch(2);
    let (mb_inline, _) = make_mailbox_and_watch(3);

    // Pre-populate historical items in all 3 buckets BEFORE subscribing.
    for (mb, payload) in [
        (&mb_full, b"hist-full".as_slice()),
        (&mb_notify, b"hist-notify".as_slice()),
        (&mb_inline, b"hist-inline".as_slice()),
    ] {
        let env_hist = seal_hint_with_pow(mb, payload.to_vec());
        assert!(matches!(
            send_raw_drop_put(&sender, custodian.endpoint, env_hist).await,
            BlindDropPutResp::Ok { .. }
        ));
    }

    // Determine exact threshold between compact (32 B hint) and oversized (700 B hint) envelopes.
    let compact_env = seal_hint_with_pow(&mb_inline, vec![0x11; 32]);
    let oversized_env = seal_hint_with_pow(&mb_inline, vec![0x22; 700]);
    let compact_len = u32::try_from(compact_env.to_canonical_bytes().len()).expect("u32");
    let oversized_len = u32::try_from(oversized_env.to_canonical_bytes().len()).expect("u32");
    let inline_threshold = compact_len.saturating_add(16);
    assert!(oversized_len > inline_threshold);

    // 1. Open ONE subscribe stream mixing Full, NotifyOnly (Fresh -> skip history), and
    //    InlineUpTo(threshold) with start_at_tail=true.
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = sender
        .local
        .raw_net()
        .connect(custodian.endpoint, alpn.clone())
        .await
        .expect("connect");
    let stream = conn.open_bi().await.expect("open bi");
    stream
        .send_frame(Bytes::from(
            ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::Subscribe).to_canonical_bytes(),
        ))
        .await
        .expect("preamble");
    let ch_bytes = stream
        .recv_frame()
        .await
        .expect("recv chal")
        .expect("chal frame");
    let challenge = BlindDropSubChallenge::from_canonical_bytes(&ch_bytes).expect("decode chal");

    let auth_full = BlindMailboxSubAuth::sign_with_mode(
        &mb_full,
        custodian.endpoint,
        challenge.nonce,
        DropCursorState::Fresh,
        DropSubDeliveryMode::Full,
        false,
    )
    .expect("sign full");
    let auth_notify = BlindMailboxSubAuth::sign_with_mode(
        &mb_notify,
        custodian.endpoint,
        challenge.nonce,
        DropCursorState::Fresh,
        DropSubDeliveryMode::NotifyOnly,
        false,
    )
    .expect("sign notify");
    let auth_inline = BlindMailboxSubAuth::sign_with_mode(
        &mb_inline,
        custodian.endpoint,
        challenge.nonce,
        DropCursorState::Fresh,
        DropSubDeliveryMode::InlineUpTo(inline_threshold),
        true,
    )
    .expect("sign inline");

    // Verify delivery_mode, start_at_tail, and custodian EndpointId are cryptographically bound.
    assert!(auth_notify.verify(custodian.endpoint, challenge.nonce));
    assert!(!auth_notify.verify(custodian_b.endpoint, challenge.nonce));
    let mut tampered_mode = auth_notify;
    tampered_mode.delivery_mode = DropSubDeliveryMode::Full;
    assert!(!tampered_mode.verify(custodian.endpoint, challenge.nonce));
    let mut tampered_tail = auth_notify;
    tampered_tail.start_at_tail = true;
    assert!(!tampered_tail.verify(custodian.endpoint, challenge.nonce));

    stream
        .send_frame(Bytes::from(
            BlindDropSubReq {
                subscriptions: vec![auth_full, auth_notify, auth_inline],
                credential: BlindAdmissionCredentialV1::Public,
            }
            .to_canonical_bytes(),
        ))
        .await
        .expect("send sub req");

    let hello_raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("hello timeout")
        .expect("recv ok")
        .expect("hello frame");
    let boot_epoch = match DropStreamFrame::from_canonical_bytes(&hello_raw).expect("decode hello")
    {
        DropStreamFrame::Hello {
            custodian_boot_epoch,
            watermarks,
        } => {
            assert_eq!(watermarks.len(), 3);
            custodian_boot_epoch
        }
        other => panic!("expected Hello, got {other:?}"),
    };

    // Only mb_full replays its historical item (seq=1); mb_notify and mb_inline skipped history!
    let replay_raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("replay timeout")
        .expect("recv ok")
        .expect("replay frame");
    match DropStreamFrame::from_canonical_bytes(&replay_raw).expect("decode replay") {
        DropStreamFrame::Item { bucket, seq, .. } => {
            assert_eq!(bucket, mb_full.mailbox_id);
            assert_eq!(seq.get(), 1);
        }
        other => panic!("expected historical Item for mb_full, got {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(80), stream.recv_frame())
            .await
            .is_err(),
        "NotifyOnly+Fresh and start_at_tail=true buckets must not replay historical backlog"
    );

    // 2. Deposit live items:
    //    - mb_notify receives compact Notify with cross-custodian identical pin_id.
    //    - mb_inline receives Item for compact_env and Notify for oversized_env.
    let live_notify_env = seal_hint_with_pow(&mb_notify, vec![0x33; 40]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, live_notify_env.clone()).await,
        BlindDropPutResp::Ok { .. }
    ));
    let notify_frame_raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("notify timeout")
        .expect("recv ok")
        .expect("notify frame");
    let (notify_seq, pin_on_custodian_a) =
        match DropStreamFrame::from_canonical_bytes(&notify_frame_raw).expect("decode notify") {
            DropStreamFrame::Notify {
                bucket,
                seq,
                pin_id,
                byte_len,
            } => {
                assert_eq!(bucket, mb_notify.mailbox_id);
                assert_eq!(seq.get(), 2);
                assert_eq!(
                    byte_len as usize,
                    live_notify_env.to_canonical_bytes().len()
                );
                (seq, pin_id)
            }
            other => panic!("expected Notify for mb_notify, got {other:?}"),
        };

    // Deposit exact same envelope to custodian_b and observe via external observer -> identical pin_id!
    let (_, watch_notify) = make_mailbox_and_watch(2);
    let mut obs_b = sender
        .fabric
        .open_external_blind_observer_stream(
            custodian_b.endpoint,
            vec![(
                watch_notify.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            )],
            None,
            true,
        )
        .await
        .expect("open observer on custodian_b");
    assert!(matches!(
        send_raw_drop_put(&sender, custodian_b.endpoint, live_notify_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev_b = tokio::time::timeout(Duration::from_secs(2), obs_b.recv())
        .await
        .expect("custodian_b event timeout")
        .expect("custodian_b event");
    assert_eq!(
        ev_b.pin_id, pin_on_custodian_a,
        "Notify pin_id must be identical across independent custodians for cross-replica deduplication"
    );
    drop(obs_b);

    // InlineUpTo boundary: compact_env -> Item, oversized_env -> Notify.
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, compact_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let inline_item_raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("inline item timeout")
        .expect("recv ok")
        .expect("inline item frame");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&inline_item_raw).expect("decode inline item"),
        DropStreamFrame::Item { bucket, seq, .. } if bucket == mb_inline.mailbox_id && seq.get() == 2
    ));

    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, oversized_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let inline_notify_raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("inline notify timeout")
        .expect("recv ok")
        .expect("inline notify frame");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&inline_notify_raw).expect("decode inline notify"),
        DropStreamFrame::Notify { bucket, seq, byte_len, .. }
            if bucket == mb_inline.mailbox_id && seq.get() == 3 && byte_len == oversized_len
    ));

    // 3. In-place AddBuckets mode switch (NotifyOnly -> InlineUpTo -> NotifyOnly) with ZERO reconnect!
    let streams_before_switch = hub.streams_opened_count(sender.endpoint, custodian.endpoint);
    let upgrade_auth = BlindMailboxSubAuth::sign_with_mode(
        &mb_notify,
        custodian.endpoint,
        challenge.nonce,
        DropCursorState::Anchored {
            custodian_boot_epoch: boot_epoch,
            last_seq: notify_seq.get(),
        },
        DropSubDeliveryMode::InlineUpTo(4096),
        true,
    )
    .expect("sign upgrade");
    stream
        .send_frame(Bytes::from(
            BlindDropSubControlFrame::AddBuckets {
                subscriptions: vec![DropSubscribeCursor {
                    bucket: mb_notify.mailbox_id,
                    cursor: upgrade_auth.cursor,
                    delivery_mode: upgrade_auth.delivery_mode,
                    start_at_tail: upgrade_auth.start_at_tail,
                }],
                auths: vec![upgrade_auth],
            }
            .to_canonical_bytes(),
        ))
        .await
        .expect("send upgrade AddBuckets");
    let confirm_hello = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("confirm hello timeout")
        .expect("recv ok")
        .expect("confirm hello frame");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&confirm_hello).expect("decode confirm hello"),
        DropStreamFrame::Hello { watermarks, .. }
            if watermarks.len() == 1 && watermarks[0].bucket == mb_notify.mailbox_id
    ));
    assert_eq!(
        hub.streams_opened_count(sender.endpoint, custodian.endpoint),
        streams_before_switch,
        "in-place mode switch must not open a new stream"
    );

    let after_upgrade_env = seal_hint_with_pow(&mb_notify, vec![0x44; 24]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, after_upgrade_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let upgraded_raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("upgraded item timeout")
        .expect("recv ok")
        .expect("upgraded item frame");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&upgraded_raw).expect("decode upgraded"),
        DropStreamFrame::Item { bucket, seq, .. } if bucket == mb_notify.mailbox_id && seq.get() == 3
    ));

    // Downgrade back to NotifyOnly in-place.
    let downgrade_auth = BlindMailboxSubAuth::sign_with_mode(
        &mb_notify,
        custodian.endpoint,
        challenge.nonce,
        DropCursorState::Anchored {
            custodian_boot_epoch: boot_epoch,
            last_seq: 3,
        },
        DropSubDeliveryMode::NotifyOnly,
        true,
    )
    .expect("sign downgrade");
    stream
        .send_frame(Bytes::from(
            BlindDropSubControlFrame::AddBuckets {
                subscriptions: vec![DropSubscribeCursor {
                    bucket: mb_notify.mailbox_id,
                    cursor: downgrade_auth.cursor,
                    delivery_mode: downgrade_auth.delivery_mode,
                    start_at_tail: downgrade_auth.start_at_tail,
                }],
                auths: vec![downgrade_auth],
            }
            .to_canonical_bytes(),
        ))
        .await
        .expect("send downgrade AddBuckets");
    let downgrade_hello = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("downgrade hello timeout")
        .expect("recv ok")
        .expect("downgrade hello frame");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&downgrade_hello).expect("decode downgrade hello"),
        DropStreamFrame::Hello { .. }
    ));
    let after_downgrade_env = seal_hint_with_pow(&mb_notify, vec![0x55; 24]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, after_downgrade_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let downgraded_raw = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
        .await
        .expect("downgraded notify timeout")
        .expect("recv ok")
        .expect("downgraded notify frame");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&downgraded_raw).expect("decode downgraded"),
        DropStreamFrame::Notify { bucket, seq, .. } if bucket == mb_notify.mailbox_id && seq.get() == 4
    ));
    stream.close().await;
    conn.close().await;

    // 4. Explicit Anchored cursor reconnect with NotifyOnly + start_at_tail=false replays ONLY
    //    missed notifications (seq=5), skipping seq <= 4.
    let missed_env = seal_hint_with_pow(&mb_notify, vec![0x66; 24]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, missed_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let mut anchored_obs = sender
        .fabric
        .open_external_blind_observer_stream(
            custodian.endpoint,
            vec![(
                watch_notify,
                DropCursorState::Anchored {
                    custodian_boot_epoch: boot_epoch,
                    last_seq: 4,
                },
                DropSubDeliveryMode::NotifyOnly,
                false,
            )],
            None,
            true,
        )
        .await
        .expect("open anchored observer");
    let missed_ev = tokio::time::timeout(Duration::from_secs(2), anchored_obs.recv())
        .await
        .expect("missed notify timeout")
        .expect("missed notify event");
    assert_eq!(missed_ev.bucket, mb_notify.mailbox_id);
    assert_eq!(missed_ev.seq.get(), 5);
    assert!(missed_ev.envelope.is_none());
    drop(anchored_obs);

    // 5. Tampered delivery_mode in BlindDropSubReq fails closed with Unauthorized on wire.
    let bad_conn = sender
        .local
        .raw_net()
        .connect(custodian.endpoint, alpn)
        .await
        .expect("connect bad");
    let bad_stream = bad_conn.open_bi().await.expect("open bad bi");
    bad_stream
        .send_frame(Bytes::from(
            ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::Subscribe).to_canonical_bytes(),
        ))
        .await
        .expect("bad preamble");
    let bad_ch_raw = bad_stream
        .recv_frame()
        .await
        .expect("recv bad chal")
        .expect("bad chal");
    let bad_ch = BlindDropSubChallenge::from_canonical_bytes(&bad_ch_raw).expect("decode bad chal");
    let mut forged = BlindMailboxSubAuth::sign_with_mode(
        &mb_notify,
        custodian.endpoint,
        bad_ch.nonce,
        DropCursorState::Fresh,
        DropSubDeliveryMode::NotifyOnly,
        true,
    )
    .expect("sign");
    forged.delivery_mode = DropSubDeliveryMode::Full;
    bad_stream
        .send_frame(Bytes::from(
            BlindDropSubReq {
                subscriptions: vec![forged],
                credential: BlindAdmissionCredentialV1::Public,
            }
            .to_canonical_bytes(),
        ))
        .await
        .expect("send forged sub");
    let bad_reply = tokio::time::timeout(Duration::from_secs(2), bad_stream.recv_frame())
        .await
        .expect("forged reply timeout")
        .expect("recv ok")
        .expect("unauth frame");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&bad_reply).expect("decode bad reply"),
        DropStreamFrame::Unauthorized
    ));
    bad_stream.close().await;
    bad_conn.close().await;
}

#[tokio::test]
async fn scoped_access_token_isolation_matrix_policy_decoupling_and_revocation() {
    let env = Arc::new(DeterministicEnv::new(40, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x40; 32]),
        1,
        40,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    custodian
        .fabric
        .set_blind_custodian_access_policy(BlindCustodianAccessPolicy::WhitelistOnly);

    let tok_full = custodian
        .fabric
        .create_scoped_blind_access_token(
            "Full".to_owned(),
            None,
            BlindAccessTokenScope::FullCustodian,
        )
        .await
        .expect("issue full token");
    let tok_sub = custodian
        .fabric
        .create_scoped_blind_access_token(
            "SubscribeOnly".to_owned(),
            None,
            BlindAccessTokenScope::SubscribeOnly,
        )
        .await
        .expect("issue sub token");
    let tok_push = custodian
        .fabric
        .create_scoped_blind_access_token(
            "PushAgent".to_owned(),
            None,
            BlindAccessTokenScope::PushAgent,
        )
        .await
        .expect("issue push token");

    assert_eq!(tok_full.info.scope, BlindAccessTokenScope::FullCustodian);
    assert_eq!(tok_sub.info.scope, BlindAccessTokenScope::SubscribeOnly);
    assert_eq!(tok_push.info.scope, BlindAccessTokenScope::PushAgent);

    // Reboot custodian and confirm token scopes persisted durably.
    let custodian_rebooted = custodian
        .reboot(&hub, StorageClass::Durable, Arc::clone(&env), true)
        .await;
    drop(custodian);
    let listed = custodian_rebooted
        .fabric
        .list_blind_access_tokens()
        .await
        .expect("list tokens");
    assert_eq!(listed.len(), 3);
    assert!(
        listed.iter().any(|t| t.token_id == tok_full.info.token_id
            && t.scope == BlindAccessTokenScope::FullCustodian)
    );
    assert!(
        listed.iter().any(|t| t.token_id == tok_sub.info.token_id
            && t.scope == BlindAccessTokenScope::SubscribeOnly)
    );
    assert!(listed.iter().any(
        |t| t.token_id == tok_push.info.token_id && t.scope == BlindAccessTokenScope::PushAgent
    ));

    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x41; 32]),
        2,
        41,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let configure_client_token = |uri: &str| {
        let cfg = DedicatedBlindNodeConfig::from_connection_uri(uri).expect("parse uri");
        let pair = cfg.token.clone().expect("token pair");
        client
            .fabric
            .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                dedicated_nodes: vec![cfg],
                dedicated_only: true,
                auto_blind_file_max_mb: 16,
            });
        pair
    };

    let (mb, watch) = make_mailbox_and_watch(99);
    let dom = AccessDomainId::from_bytes([0x99; 32]);
    let secret = PhaseSecret::from_bytes([0x88; 32]);
    let (cid, raw_chunk) = make_cipher_object(dom, 0x11, 2048);
    let chunk_keys = derive_blind_chunk_keys(&secret, cid);

    // 1. FullCustodian token: allowed on Put, ChunkPut, ChunkGet, Subscribe, and PushAgent admission.
    let full_pair = configure_client_token(&tok_full.connection_uri);
    assert!(matches!(
        client
            .fabric
            .drop_put_blind(
                custodian_rebooted.endpoint,
                &mb,
                BlindPayloadV1::NotifyHint(b"full-put".to_vec()),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("full put"),
        DropPutDecision::Accepted { .. }
    ));
    assert!(matches!(
        client
            .fabric
            .blind_chunk_put(
                custodian_rebooted.endpoint,
                &chunk_keys,
                &raw_chunk,
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("full chunk put"),
        BlindChunkPutDecision::Accepted { .. }
    ));
    assert!(matches!(
        client
            .fabric
            .blind_chunk_get(custodian_rebooted.endpoint, chunk_keys.blind_chunk_key)
            .await
            .expect("full chunk get"),
        BlindChunkGetResp::Found(_)
    ));
    let obs_full = client
        .fabric
        .open_external_blind_observer_stream(
            custodian_rebooted.endpoint,
            vec![(
                watch.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            )],
            Some(full_pair.clone()),
            true,
        )
        .await
        .expect("full token subscribe");
    drop(obs_full);

    // 2. SubscribeOnly token: REJECTED on Put / ChunkPut / ChunkGet / PushAgent; ACCEPTED on Subscribe!
    let sub_pair = configure_client_token(&tok_sub.connection_uri);
    assert!(matches!(
        client
            .fabric
            .drop_put_blind(
                custodian_rebooted.endpoint,
                &mb,
                BlindPayloadV1::NotifyHint(b"sub-put".to_vec()),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("sub put decision"),
        DropPutDecision::Unauthorized
    ));
    assert!(matches!(
        client
            .fabric
            .blind_chunk_put(
                custodian_rebooted.endpoint,
                &chunk_keys,
                &raw_chunk,
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("sub chunk put decision"),
        BlindChunkPutDecision::Unauthorized
    ));
    assert!(matches!(
        client
            .fabric
            .blind_chunk_get(custodian_rebooted.endpoint, chunk_keys.blind_chunk_key)
            .await
            .expect("sub chunk get decision"),
        BlindChunkGetResp::Unauthorized
    ));
    let mut obs_sub = client
        .fabric
        .open_external_blind_observer_stream(
            custodian_rebooted.endpoint,
            vec![(
                watch.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            )],
            Some(sub_pair.clone()),
            true,
        )
        .await
        .expect("SubscribeOnly token must be accepted on Subscribe");

    // 3. PushAgent token: REJECTED on Put / ChunkPut / ChunkGet / Subscribe; ACCEPTED on PushAgent admission!
    let push_pair = configure_client_token(&tok_push.connection_uri);
    assert!(matches!(
        client
            .fabric
            .drop_put_blind(
                custodian_rebooted.endpoint,
                &mb,
                BlindPayloadV1::NotifyHint(b"push-put".to_vec()),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("push put decision"),
        DropPutDecision::Unauthorized
    ));
    assert!(matches!(
        client
            .fabric
            .blind_chunk_put(
                custodian_rebooted.endpoint,
                &chunk_keys,
                &raw_chunk,
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("push chunk put decision"),
        BlindChunkPutDecision::Unauthorized
    ));
    assert!(matches!(
        client
            .fabric
            .blind_chunk_get(custodian_rebooted.endpoint, chunk_keys.blind_chunk_key)
            .await
            .expect("push chunk get decision"),
        BlindChunkGetResp::Unauthorized
    ));
    assert!(matches!(
        client
            .fabric
            .open_external_blind_observer_stream(
                custodian_rebooted.endpoint,
                vec![(
                    watch,
                    DropCursorState::Fresh,
                    DropSubDeliveryMode::NotifyOnly,
                    true,
                )],
                Some(push_pair.clone()),
                true,
            )
            .await,
        Err(FabricError::Unauthorized)
    ));

    // 4. Policy-injected admission verification & scope check for PushAgent services.
    let target_nonce = [0xAA; 32];
    let op_digest = [0xBB; 32];
    let check_push_admission = |pair: &BlindAccessTokenPair| {
        let (cred, _) = client.fabric.build_blind_admission_credential_for_target(
            custodian_rebooted.endpoint,
            target_nonce,
            op_digest,
            Some(pair),
        );
        custodian_rebooted
            .fabric
            .verify_blind_admission_with_policy(
                &cred,
                client.endpoint,
                None,
                target_nonce,
                op_digest,
                BlindCustodianAccessPolicy::WhitelistOnly,
                BlindAccessTokenScope::PushAgent,
            )
    };
    assert!(matches!(
        check_push_admission(&full_pair),
        Ok(VerifiedBlindCaller::AccessToken {
            scope: BlindAccessTokenScope::FullCustodian,
            ..
        })
    ));
    let verified_push = check_push_admission(&push_pair).expect("PushAgent token accepted");
    assert!(matches!(
        verified_push,
        VerifiedBlindCaller::AccessToken {
            scope: BlindAccessTokenScope::PushAgent,
            ..
        }
    ));
    assert_eq!(
        check_push_admission(&sub_pair),
        Err(BlindAdmissionError::Unauthorized),
        "SubscribeOnly token must be rejected for PushAgent scope"
    );

    // Caller-supplied Public policy succeeds even while local custodian is WhitelistOnly!
    assert!(matches!(
        custodian_rebooted
            .fabric
            .verify_blind_admission_with_policy(
                &BlindAdmissionCredentialV1::Public,
                client.endpoint,
                None,
                target_nonce,
                op_digest,
                BlindCustodianAccessPolicy::Public,
                BlindAccessTokenScope::PushAgent,
            ),
        Ok(VerifiedBlindCaller::Public { .. })
    ));
    // Caller-supplied WhitelistOnly policy rejects Public even if local custodian is switched to Public!
    custodian_rebooted
        .fabric
        .set_blind_custodian_access_policy(BlindCustodianAccessPolicy::Public);
    assert_eq!(
        custodian_rebooted
            .fabric
            .verify_blind_admission_with_policy(
                &BlindAdmissionCredentialV1::Public,
                client.endpoint,
                None,
                target_nonce,
                op_digest,
                BlindCustodianAccessPolicy::WhitelistOnly,
                BlindAccessTokenScope::PushAgent,
            ),
        Err(BlindAdmissionError::Unauthorized)
    );
    custodian_rebooted
        .fabric
        .set_blind_custodian_access_policy(BlindCustodianAccessPolicy::WhitelistOnly);

    // 5. Revocation watch notification + immediate invalidation of PushAgent caller & live Subscribe stream.
    let mut rev_rx = custodian_rebooted.fabric.subscribe_blind_access_rev();
    let rev_before = *rev_rx.borrow();
    assert!(
        custodian_rebooted
            .fabric
            .is_verified_blind_caller_authorized_with_policy(
                verified_push,
                BlindCustodianAccessPolicy::WhitelistOnly,
                BlindAccessTokenScope::PushAgent,
            )
    );
    assert!(
        custodian_rebooted
            .fabric
            .revoke_blind_access_token(tok_push.info.token_id)
            .await
            .expect("revoke push token")
    );
    tokio::time::timeout(Duration::from_secs(2), rev_rx.changed())
        .await
        .expect("rev watch change timeout")
        .expect("rev watch ok");
    assert!(*rev_rx.borrow() > rev_before);
    assert!(
        !custodian_rebooted
            .fabric
            .is_verified_blind_caller_authorized_with_policy(
                verified_push,
                BlindCustodianAccessPolicy::WhitelistOnly,
                BlindAccessTokenScope::PushAgent,
            )
    );
    assert_eq!(
        check_push_admission(&push_pair),
        Err(BlindAdmissionError::Unauthorized)
    );

    // Revoking SubscribeOnly token immediately terminates the live subscribe stream.
    assert!(
        custodian_rebooted
            .fabric
            .revoke_blind_access_token(tok_sub.info.token_id)
            .await
            .expect("revoke sub token")
    );
    let closed_ev = tokio::time::timeout(Duration::from_secs(2), obs_sub.recv())
        .await
        .expect("revoked subscribe stream must terminate promptly");
    assert!(closed_ev.is_none());
}

#[tokio::test]
async fn colocated_local_custodian_observer_delivers_events_with_zero_network_dials() {
    let env = Arc::new(DeterministicEnv::new(50, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let colocated = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x50; 32]),
        1,
        50,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x51; 32]),
        2,
        51,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let (mb_notify, watch_notify) = make_mailbox_and_watch(10);
    let (mb_inline, watch_inline) = make_mailbox_and_watch(11);
    let (mb_extra, watch_extra) = make_mailbox_and_watch(12);

    let compact_env = seal_hint_with_pow(&mb_inline, vec![0x11; 32]);
    let oversized_env = seal_hint_with_pow(&mb_inline, vec![0x22; 700]);
    let compact_len = u32::try_from(compact_env.to_canonical_bytes().len()).expect("u32");
    let inline_threshold = compact_len.saturating_add(16);

    // Pre-populate historical item on mb_notify (skipped via start_at_tail=true) and mb_inline
    // (replayed via start_at_tail=false).
    let hist_notify = seal_hint_with_pow(&mb_notify, vec![0x01; 16]);
    assert!(matches!(
        send_raw_drop_put(&sender, colocated.endpoint, hist_notify).await,
        BlindDropPutResp::Ok { .. }
    ));
    assert!(matches!(
        send_raw_drop_put(&sender, colocated.endpoint, compact_env).await,
        BlindDropPutResp::Ok { .. }
    ));

    let mut local_obs = colocated
        .fabric
        .subscribe_local_custodian_observer(vec![
            (
                watch_notify.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            ),
            (
                watch_inline.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::InlineUpTo(inline_threshold),
                false,
            ),
        ])
        .await
        .expect("subscribe local custodian observer");

    // ZERO loopback network dials!
    assert_eq!(
        hub.streams_opened_count(colocated.endpoint, colocated.endpoint),
        0,
        "co-located local observer must open zero network streams"
    );

    // Backlog replay yields compact_env on mb_inline with Some(envelope).
    let ev1: ExternalBlindDropEvent =
        tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
            .await
            .expect("ev1 timeout")
            .expect("ev1");
    assert_eq!(ev1.custodian, colocated.endpoint);
    assert_eq!(ev1.bucket, mb_inline.mailbox_id);
    assert_eq!(ev1.seq.get(), 1);
    assert!(ev1.envelope.is_some());

    // Oversized live deposit on mb_inline downgrades to Notify (envelope: None).
    assert!(matches!(
        send_raw_drop_put(&sender, colocated.endpoint, oversized_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev2 = tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
        .await
        .expect("ev2 timeout")
        .expect("ev2");
    assert_eq!(ev2.bucket, mb_inline.mailbox_id);
    assert_eq!(ev2.seq.get(), 2);
    assert!(ev2.envelope.is_none());

    // Live deposit on mb_notify arrives as Notify (envelope: None).
    let live_notify = seal_hint_with_pow(&mb_notify, vec![0x77; 20]);
    assert!(matches!(
        send_raw_drop_put(&sender, colocated.endpoint, live_notify).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev3 = tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
        .await
        .expect("ev3 timeout")
        .expect("ev3");
    assert_eq!(ev3.bucket, mb_notify.mailbox_id);
    assert_eq!(ev3.seq.get(), 2);
    assert!(ev3.envelope.is_none());

    // Dynamic add_or_update_watches: upgrade mb_notify to InlineUpTo(4096) and add mb_extra.
    local_obs
        .add_or_update_watches(vec![
            (
                watch_notify.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::InlineUpTo(4096),
                true,
            ),
            (
                watch_extra,
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            ),
        ])
        .await
        .expect("add_or_update_watches");

    let live_notify_inline = seal_hint_with_pow(&mb_notify, vec![0x88; 20]);
    assert!(matches!(
        send_raw_drop_put(&sender, colocated.endpoint, live_notify_inline).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev4 = tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
        .await
        .expect("ev4 timeout")
        .expect("ev4");
    assert_eq!(ev4.bucket, mb_notify.mailbox_id);
    assert_eq!(ev4.seq.get(), 3);
    assert!(ev4.envelope.is_some());

    let live_extra = seal_hint_with_pow(&mb_extra, vec![0x99; 20]);
    assert!(matches!(
        send_raw_drop_put(&sender, colocated.endpoint, live_extra).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev5 = tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
        .await
        .expect("ev5 timeout")
        .expect("ev5");
    assert_eq!(ev5.bucket, mb_extra.mailbox_id);
    assert_eq!(ev5.seq.get(), 1);
    assert!(ev5.envelope.is_none());

    // Remove mb_extra -> further deposits to mb_extra produce no events.
    local_obs
        .remove_buckets(vec![mb_extra.mailbox_id])
        .await
        .expect("remove_buckets");
    let silent_extra = seal_hint_with_pow(&mb_extra, vec![0xAA; 20]);
    assert!(matches!(
        send_raw_drop_put(&sender, colocated.endpoint, silent_extra).await,
        BlindDropPutResp::Ok { .. }
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(80), local_obs.recv())
            .await
            .is_err(),
        "removed bucket must stop delivering events"
    );

    // Switching custodian to Off terminates the local observer cleanly.
    colocated
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let end_ev = tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
        .await
        .expect("local observer must close on custodian Off");
    assert!(end_ev.is_none());
    assert!(!local_obs.is_alive());

    // Re-enable Active, open a fresh local observer, and verify lock() also terminates it cleanly.
    colocated
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Active);
    let mut local_obs_2 = colocated
        .fabric
        .subscribe_local_custodian_observer(vec![(
            watch_notify,
            DropCursorState::Fresh,
            DropSubDeliveryMode::NotifyOnly,
            true,
        )])
        .await
        .expect("subscribe local observer 2");
    colocated.fabric.lock().await.expect("lock colocated");
    let end_lock = tokio::time::timeout(Duration::from_secs(2), local_obs_2.recv())
        .await
        .expect("local observer must close on lock()");
    assert!(end_lock.is_none());
    assert_eq!(
        hub.streams_opened_count(colocated.endpoint, colocated.endpoint),
        0,
        "still zero loopback dials across full local observer lifecycle"
    );
}

#[tokio::test]
async fn external_remote_blind_observer_isolates_cursors_bypasses_dedicated_only_and_shards() {
    let env = Arc::new(DeterministicEnv::new(60, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x60; 32]),
        1,
        60,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let observer = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x61; 32]),
        2,
        61,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x62; 32]),
        3,
        62,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // Configure strict personal `dedicated_only: true` with NO dedicated nodes on observer!
    observer
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: Vec::new(),
            dedicated_only: true,
            auto_blind_file_max_mb: 16,
        });

    let (mb0, watch0) = make_mailbox_and_watch(1);
    // 1. allow_public_dht_dial == false fails closed under dedicated_only!
    assert!(matches!(
        observer
            .fabric
            .open_external_blind_observer_stream(
                custodian.endpoint,
                vec![(
                    watch0.clone(),
                    DropCursorState::Fresh,
                    DropSubDeliveryMode::NotifyOnly,
                    true,
                )],
                None,
                false,
            )
            .await,
        Err(FabricError::Unauthorized)
    ));

    // 2. allow_public_dht_dial == true succeeds even under local dedicated_only, and NEVER touches
    //    FabricBucket::DropCursors!
    assert!(
        observer
            .fabric
            .drop_cursor(custodian.endpoint, mb0.mailbox_id)
            .is_none()
    );
    let mut single_obs = observer
        .fabric
        .open_external_blind_observer_stream(
            custodian.endpoint,
            vec![(
                watch0.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::InlineUpTo(4096),
                true,
            )],
            None,
            true,
        )
        .await
        .expect("allow_public_dht_dial=true must bypass personal dedicated_only");
    assert_eq!(single_obs.shard_count().await, 1);

    let put_0 = seal_hint_with_pow(&mb0, vec![0x12; 32]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, put_0).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev0 = tokio::time::timeout(Duration::from_secs(2), single_obs.recv())
        .await
        .expect("ev0 timeout")
        .expect("ev0");
    assert_eq!(ev0.bucket, mb0.mailbox_id);
    assert_eq!(ev0.seq.get(), 1);
    assert!(ev0.envelope.is_some());
    assert!(
        observer
            .fabric
            .drop_cursor(custodian.endpoint, mb0.mailbox_id)
            .is_none(),
        "external observer MUST NEVER write to FabricBucket::DropCursors"
    );

    // Incremental mode switch + remove on single shard.
    let (mb_inc, watch_inc) = make_mailbox_and_watch(2);
    single_obs
        .add_or_update_buckets(vec![
            (
                watch0,
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            ),
            (
                watch_inc,
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            ),
        ])
        .await
        .expect("incremental add_or_update");
    assert_eq!(single_obs.shard_count().await, 1);
    let put_0_notify = seal_hint_with_pow(&mb0, vec![0x13; 32]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, put_0_notify).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev0_notify = tokio::time::timeout(Duration::from_secs(2), single_obs.recv())
        .await
        .expect("ev0 notify timeout")
        .expect("ev0 notify");
    assert_eq!(ev0_notify.bucket, mb0.mailbox_id);
    assert!(ev0_notify.envelope.is_none());

    single_obs
        .remove_buckets(vec![mb_inc.mailbox_id])
        .await
        .expect("remove mb_inc");
    drop(single_obs);

    // 3. Automatic sharding across > MAX_DROP_BUCKETS_PER_STREAM (512 + 1 = 513 buckets -> 2 shards)!
    let total_buckets = MAX_DROP_BUCKETS_PER_STREAM + 1;
    let mut keys_list = Vec::with_capacity(total_buckets);
    let mut specs: Vec<ExternalBlindWatchSpec> = Vec::with_capacity(total_buckets);
    for i in 0..total_buckets {
        let idx = u16::try_from(100 + i).expect("u16 idx");
        let (mb, watch) = make_mailbox_and_watch(idx);
        keys_list.push(mb);
        specs.push((
            watch,
            DropCursorState::Fresh,
            DropSubDeliveryMode::NotifyOnly,
            true,
        ));
    }

    let mut sharded = observer
        .fabric
        .open_external_blind_observer_stream(custodian.endpoint, specs, None, true)
        .await
        .expect("open sharded external observer for 513 buckets");
    assert_eq!(
        sharded.shard_count().await,
        2,
        "513 buckets must automatically shard across 2 custodian streams"
    );

    // Deposit into bucket #0 (shard 0) and bucket #512 (shard 1) and verify BOTH arrive!
    let first_mb = &keys_list[0];
    let last_mb = &keys_list[MAX_DROP_BUCKETS_PER_STREAM];
    let env_first = seal_hint_with_pow(first_mb, vec![0xA1; 16]);
    let env_last = seal_hint_with_pow(last_mb, vec![0xB2; 16]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, env_first).await,
        BlindDropPutResp::Ok { .. }
    ));
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, env_last).await,
        BlindDropPutResp::Ok { .. }
    ));

    let mut seen_buckets = BTreeSet::new();
    for _ in 0..2 {
        let ev = tokio::time::timeout(Duration::from_secs(2), sharded.recv())
            .await
            .expect("sharded event timeout")
            .expect("sharded event");
        assert!(ev.envelope.is_none());
        seen_buckets.insert(ev.bucket);
    }
    assert!(seen_buckets.contains(&first_mb.mailbox_id));
    assert!(seen_buckets.contains(&last_mb.mailbox_id));

    // Confirm zero DropCursors pollution even after 513-bucket sharded observation.
    assert!(
        observer
            .fabric
            .drop_cursor(custodian.endpoint, first_mb.mailbox_id)
            .is_none()
    );
    assert!(
        observer
            .fabric
            .drop_cursor(custodian.endpoint, last_mb.mailbox_id)
            .is_none()
    );

    // 4. Incremental overflow sharding: adding a 514th bucket on an existing 2-shard observer
    //    packs into shard 1 (no 3rd shard), and filling beyond 1024 opens a 3rd shard cleanly.
    let (mb_extra_shard, watch_extra_shard) = make_mailbox_and_watch(900);
    sharded
        .add_or_update_buckets(vec![(
            watch_extra_shard,
            DropCursorState::Fresh,
            DropSubDeliveryMode::NotifyOnly,
            true,
        )])
        .await
        .expect("pack 514th bucket into shard 1");
    assert_eq!(sharded.shard_count().await, 2);
    let env_extra_shard = seal_hint_with_pow(&mb_extra_shard, vec![0xC3; 16]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, env_extra_shard).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev_extra = tokio::time::timeout(Duration::from_secs(2), sharded.recv())
        .await
        .expect("514th bucket event timeout")
        .expect("514th bucket event");
    assert_eq!(ev_extra.bucket, mb_extra_shard.mailbox_id);
    assert!(ev_extra.envelope.is_none());
}

fn solve_pow_starting_at(keys: &BlindMailboxKeys, difficulty_bits: u8, start_nonce: u64) -> u64 {
    let mut nonce = start_nonce;
    loop {
        if peer_fabric::verify_first_write_pow(
            keys.mailbox_id,
            keys.write_vk,
            nonce,
            difficulty_bits,
        ) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

#[tokio::test]
async fn deterministic_pin_id_across_pow_nonces_and_idempotent_renewal() {
    let env = Arc::new(DeterministicEnv::new(70, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian_a = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x70; 32]),
        1,
        70,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let custodian_b = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x71; 32]),
        2,
        71,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x72; 32]),
        3,
        72,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let (mb, watch) = make_mailbox_and_watch(700);
    let payload = BlindPayloadV1::NotifyHint(b"cross-custodian-dedup-hint".to_vec());
    let pow_a = solve_pow_starting_at(&mb, DEFAULT_BLIND_POW_DIFFICULTY_BITS, 0);
    let pow_b = solve_pow_starting_at(&mb, DEFAULT_BLIND_POW_DIFFICULTY_BITS, pow_a + 1);
    assert_ne!(pow_a, pow_b);

    let env_a = BlindCipherEnvelopeV1::seal(&mb, &payload, pow_a).expect("seal env_a");
    let env_b = BlindCipherEnvelopeV1::seal(&mb, &payload, pow_b).expect("seal env_b");
    assert_eq!(env_a.ciphertext, env_b.ciphertext);
    assert_ne!(env_a.pow_nonce, env_b.pow_nonce);
    assert_ne!(env_a.to_canonical_bytes(), env_b.to_canonical_bytes());

    let mut obs_a = sender
        .fabric
        .open_external_blind_observer_stream(
            custodian_a.endpoint,
            vec![(
                watch.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            )],
            None,
            true,
        )
        .await
        .expect("open obs_a");
    let mut obs_b = sender
        .fabric
        .open_external_blind_observer_stream(
            custodian_b.endpoint,
            vec![(
                watch,
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            )],
            None,
            true,
        )
        .await
        .expect("open obs_b");

    // Deposit env_a to custodian_a and env_b (different pow_nonce!) to custodian_b.
    let seq_a = match send_raw_drop_put(&sender, custodian_a.endpoint, env_a.clone()).await {
        BlindDropPutResp::Ok { seq, .. } => seq,
        other => panic!("expected Ok on custodian_a, got {other:?}"),
    };
    assert!(matches!(
        send_raw_drop_put(&sender, custodian_b.endpoint, env_b.clone()).await,
        BlindDropPutResp::Ok { .. }
    ));

    let ev_a = tokio::time::timeout(Duration::from_secs(2), obs_a.recv())
        .await
        .expect("obs_a timeout")
        .expect("obs_a ev");
    let ev_b = tokio::time::timeout(Duration::from_secs(2), obs_b.recv())
        .await
        .expect("obs_b timeout")
        .expect("obs_b ev");
    assert_eq!(
        ev_a.pin_id, ev_b.pin_id,
        "pin_id MUST be identical across custodians even with differing pow_nonce and write_sig"
    );

    // Same-custodian PoW-retry / renewal with env_b (different pow_nonce, same ciphertext):
    // MUST return the SAME seq, sign DurableAck over env_b's digest, NOT write a second redundant
    // blob, and NOT emit a duplicate Notify event!
    let accounting_before = custodian_a
        .local
        .inspect_storage_accounting(1024)
        .await
        .expect("accounting before");
    let retry_resp = send_raw_drop_put(&sender, custodian_a.endpoint, env_b.clone()).await;
    match retry_resp {
        BlindDropPutResp::Ok { ack, seq, .. } => {
            assert_eq!(seq, seq_a, "PoW retry renewal must keep existing seq");
            let env_b_digest = derive_content_hash(&env_b.to_canonical_bytes());
            assert!(
                verify_drop_put_ack(
                    *ack,
                    Some(custodian_a.device.device_ref()),
                    mb.mailbox_id,
                    env_b_digest,
                )
                .is_some(),
                "renewal DurableAck must sign submitted envelope digest"
            );
        }
        other => panic!("expected Ok on renewal, got {other:?}"),
    }
    let accounting_after = custodian_a
        .local
        .inspect_storage_accounting(1024)
        .await
        .expect("accounting after");
    assert_eq!(
        accounting_after.total_physical_blob_bytes, accounting_before.total_physical_blob_bytes,
        "idempotent renewal with different pow_nonce must not write a second redundant blob"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(80), obs_a.recv())
            .await
            .is_err(),
        "idempotent renewal must not push a duplicate Notify"
    );
}

#[tokio::test]
async fn external_observer_fails_closed_against_byzantine_custodian_envelopes() {
    let env = Arc::new(DeterministicEnv::new(75, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let observer = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x75; 32]),
        1,
        75,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let (mb_target, watch_target) = make_mailbox_and_watch(750);
    let (mb_other, _) = make_mailbox_and_watch(751);

    let valid_compact = seal_hint_with_pow(&mb_target, vec![0x11; 32]);
    let compact_len = u32::try_from(valid_compact.to_canonical_bytes().len()).expect("u32");
    let valid_oversized = seal_hint_with_pow(&mb_target, vec![0x22; 700]);
    assert!(valid_oversized.to_canonical_bytes().len() > (compact_len as usize + 16));

    let mut forged_sig_env = valid_compact.clone();
    let mut bad_sig = *forged_sig_env.write_sig.as_bytes();
    bad_sig[0] ^= 0xFF;
    forged_sig_env.write_sig = node_substrate::Ed25519Signature::from_bytes(bad_sig);

    let other_mailbox_env = seal_hint_with_pow(&mb_other, vec![0x33; 32]);

    let cases: Vec<(&str, DropSubDeliveryMode, DropStreamFrame)> = vec![
        (
            "forged write_sig",
            DropSubDeliveryMode::Full,
            DropStreamFrame::Item {
                bucket: mb_target.mailbox_id,
                seq: NonZeroU64::MIN,
                envelope: Box::new(forged_sig_env),
            },
        ),
        (
            "mismatched mailbox_id/keys",
            DropSubDeliveryMode::Full,
            DropStreamFrame::Item {
                bucket: mb_target.mailbox_id,
                seq: NonZeroU64::MIN,
                envelope: Box::new(other_mailbox_env),
            },
        ),
        (
            "unexpected Item on NotifyOnly bucket",
            DropSubDeliveryMode::NotifyOnly,
            DropStreamFrame::Item {
                bucket: mb_target.mailbox_id,
                seq: NonZeroU64::MIN,
                envelope: Box::new(valid_compact),
            },
        ),
        (
            "oversized Item violating InlineUpTo limit",
            DropSubDeliveryMode::InlineUpTo(compact_len + 16),
            DropStreamFrame::Item {
                bucket: mb_target.mailbox_id,
                seq: NonZeroU64::MIN,
                envelope: Box::new(valid_oversized),
            },
        ),
    ];

    for (idx, (label, requested_mode, malicious_frame)) in cases.into_iter().enumerate() {
        let mock_ep = EndpointId::from_bytes([0xE0 + u8::try_from(idx).expect("u8"); 32]);
        let mock_net = hub.register_endpoint(mock_ep);
        let bucket_id = mb_target.mailbox_id;
        let server_task = tokio::spawn(async move {
            let Some(conn) = mock_net.accept_connection().await else {
                return;
            };
            let Some(stream) = conn.accept_bi().await else {
                return;
            };
            let _preamble = stream.recv_frame().await;
            let chal = BlindDropSubChallenge { nonce: [0x5A; 32] };
            let _ = stream
                .send_frame(Bytes::from(chal.to_canonical_bytes()))
                .await;
            let _sub_req = stream.recv_frame().await;
            let hello = DropStreamFrame::Hello {
                custodian_boot_epoch: NonZeroU64::MIN,
                watermarks: vec![DropBucketWatermark {
                    bucket: bucket_id,
                    range: DropBucketRange::Empty { latest_seq: 0 },
                }],
            };
            let _ = stream
                .send_frame(Bytes::from(hello.to_canonical_bytes()))
                .await;
            let _ = stream
                .send_frame(Bytes::from(malicious_frame.to_canonical_bytes()))
                .await;
            // Wait until the observer disconnects fail-closed.
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame()).await;
            stream.close().await;
            conn.close().await;
        });

        let mut obs = observer
            .fabric
            .open_external_blind_observer_stream(
                mock_ep,
                vec![(
                    watch_target.clone(),
                    DropCursorState::Fresh,
                    requested_mode,
                    false,
                )],
                None,
                true,
            )
            .await
            .unwrap_or_else(|e| panic!("open observer for case '{label}': {e:?}"));

        let res = tokio::time::timeout(Duration::from_secs(2), obs.recv())
            .await
            .unwrap_or_else(|_| panic!("observer must disconnect promptly on case '{label}'"));
        assert!(
            res.is_none(),
            "Byzantine case '{label}' MUST fail closed without forwarding any event, got {res:?}"
        );
        assert!(
            !obs.is_alive().await,
            "Byzantine case '{label}' MUST mark shard dead"
        );
        server_task.abort();
    }
}

#[tokio::test]
async fn observer_backpressure_never_deadlocks_add_or_hangs_lock_teardown() {
    let env = Arc::new(DeterministicEnv::new(80, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x80; 32]),
        1,
        80,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let observer = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x81; 32]),
        2,
        81,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x82; 32]),
        3,
        82,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // Issue a privileged token for sender so 280 puts skip PoW and burst cleanly.
    let tok = custodian
        .fabric
        .create_scoped_blind_access_token(
            "Bulk".to_owned(),
            None,
            BlindAccessTokenScope::FullCustodian,
        )
        .await
        .expect("bulk token");
    let cfg = DedicatedBlindNodeConfig::from_connection_uri(&tok.connection_uri).expect("parse");
    sender
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![cfg],
            dedicated_only: false,
            auto_blind_file_max_mb: 16,
        });

    let (mb_seed, watch_seed) = make_mailbox_and_watch(800);
    let (mb_bulk, watch_bulk) = make_mailbox_and_watch(801);
    let total_items: usize = 280; // Exceeds SUBSCRIBER_CHANNEL_CAPACITY (256)
    for i in 0..total_items {
        let hint = format!("bulk-item-{i:04}").into_bytes();
        assert!(matches!(
            sender
                .fabric
                .drop_put_blind(
                    custodian.endpoint,
                    &mb_bulk,
                    BlindPayloadV1::NotifyHint(hint),
                    DropTtlMs::default_ttl(),
                )
                .await
                .expect("bulk put"),
            DropPutDecision::Accepted { .. }
        ));
    }

    // 1. Single-task LocalObserverHandle::add_or_update_watches with 280 backlog items MUST NOT
    //    deadlock even when the caller hasn't drained event_rx yet!
    let mut local_obs = custodian
        .fabric
        .subscribe_local_custodian_observer(vec![(
            watch_seed.clone(),
            DropCursorState::Fresh,
            DropSubDeliveryMode::NotifyOnly,
            true,
        )])
        .await
        .expect("open local obs");
    tokio::time::timeout(
        Duration::from_secs(2),
        local_obs.add_or_update_watches(vec![(
            watch_bulk.clone(),
            DropCursorState::Fresh,
            DropSubDeliveryMode::InlineUpTo(4096),
            false,
        )]),
    )
    .await
    .expect("single-task add_or_update_watches with >256 backlog must not deadlock")
    .expect("add_or_update ok");

    let mut received = 0usize;
    while received < total_items {
        let ev = tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
            .await
            .expect("drain timeout")
            .expect("bulk event");
        assert_eq!(ev.bucket, mb_bulk.mailbox_id);
        assert!(ev.envelope.is_some());
        received += 1;
    }
    drop(local_obs);

    // 2. Full-channel backpressure on ExternalBlindObserver -> lock() tears down promptly without hang!
    let ext_obs = observer
        .fabric
        .open_external_blind_observer_stream(
            custodian.endpoint,
            vec![(
                watch_bulk.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::InlineUpTo(4096),
                false,
            )],
            None,
            true,
        )
        .await
        .expect("open backpressured ext obs");
    // Wait briefly so the 256-slot event_rx fills completely and shard blocks on reserve().
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::timeout(Duration::from_secs(2), observer.fabric.lock())
        .await
        .expect("observer lock must not hang under full event_rx backpressure")
        .expect("observer lock ok");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while ext_obs.is_alive().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "external observer shard must exit promptly on lock() even when event_rx is full"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(matches!(
        ext_obs
            .add_or_update_buckets(vec![(
                watch_seed.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            )])
            .await,
        Err(FabricError::Unauthorized)
    ));
    drop(ext_obs);

    // 3. Full-channel backpressure on LocalObserver -> lock() tears down promptly without hang!
    let local_bp = custodian
        .fabric
        .subscribe_local_custodian_observer(vec![(
            watch_bulk,
            DropCursorState::Fresh,
            DropSubDeliveryMode::InlineUpTo(4096),
            false,
        )])
        .await
        .expect("open backpressured local obs");
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::timeout(Duration::from_secs(2), custodian.fabric.lock())
        .await
        .expect("custodian lock must not hang under full local observer backpressure")
        .expect("custodian lock ok");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while local_bp.is_alive() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "local observer task must exit promptly on lock() even when event_rx is full"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _ = mb_seed;
}

struct LockAdmissionProbeHandler {
    fabric: Arc<FabricNode>,
    caller_ep: EndpointId,
    token_cred: BlindAdmissionCredentialV1,
    verified_before_lock: VerifiedBlindCaller,
    public_rejected_in_on_lock: AtomicBool,
    token_rejected_in_on_lock: AtomicBool,
    recheck_rejected_in_on_lock: AtomicBool,
}

impl NodeServiceHandler for LockAdmissionProbeHandler {
    fn inbound_pool(&self) -> ServiceInboundPool {
        ServiceInboundPool::ControlRpc
    }

    fn max_frame_bytes(&self) -> usize {
        1024
    }

    fn handle_stream(&self, ctx: ServiceStreamContext) -> FabricFuture<'_, ()> {
        Box::pin(async move {
            ctx.close().await;
        })
    }

    fn on_lock(&self) {
        let pub_res = self.fabric.verify_blind_admission_with_policy(
            &BlindAdmissionCredentialV1::Public,
            self.caller_ep,
            None,
            [0x11; 32],
            [0x22; 32],
            BlindCustodianAccessPolicy::Public,
            BlindAccessTokenScope::PushAgent,
        );
        self.public_rejected_in_on_lock.store(
            pub_res == Err(BlindAdmissionError::Unauthorized),
            Ordering::Release,
        );

        let tok_res = self.fabric.verify_blind_admission_with_policy(
            &self.token_cred,
            self.caller_ep,
            None,
            [0x11; 32],
            [0x22; 32],
            BlindCustodianAccessPolicy::WhitelistOnly,
            BlindAccessTokenScope::PushAgent,
        );
        self.token_rejected_in_on_lock.store(
            tok_res == Err(BlindAdmissionError::Unauthorized),
            Ordering::Release,
        );

        let still_ok = self.fabric.is_verified_blind_caller_authorized_with_policy(
            self.verified_before_lock,
            BlindCustodianAccessPolicy::Public,
            BlindAccessTokenScope::PushAgent,
        );
        self.recheck_rejected_in_on_lock
            .store(!still_ok, Ordering::Release);
    }
}

#[tokio::test]
async fn locked_admission_fails_closed_and_clears_tokens_before_on_lock() {
    let env = Arc::new(DeterministicEnv::new(85, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let server = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x85; 32]),
        1,
        85,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x86; 32]),
        2,
        86,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let issued = server
        .fabric
        .create_scoped_blind_access_token(
            "LockTest".to_owned(),
            None,
            BlindAccessTokenScope::PushAgent,
        )
        .await
        .expect("create push token");
    let pair = DedicatedBlindNodeConfig::from_connection_uri(&issued.connection_uri)
        .expect("parse")
        .token
        .expect("token pair");
    let (token_cred, _) = client.fabric.build_blind_admission_credential_for_target(
        server.endpoint,
        [0x11; 32],
        [0x22; 32],
        Some(&pair),
    );

    // While unlocked, BOTH Public and AccessToken admission pass.
    let verified_tok = server
        .fabric
        .verify_blind_admission_with_policy(
            &token_cred,
            client.endpoint,
            None,
            [0x11; 32],
            [0x22; 32],
            BlindCustodianAccessPolicy::WhitelistOnly,
            BlindAccessTokenScope::PushAgent,
        )
        .expect("token admitted while unlocked");
    assert!(
        server
            .fabric
            .is_verified_blind_caller_authorized_with_policy(
                verified_tok,
                BlindCustodianAccessPolicy::WhitelistOnly,
                BlindAccessTokenScope::PushAgent,
            )
    );

    let probe = Arc::new(LockAdmissionProbeHandler {
        fabric: Arc::clone(&server.fabric),
        caller_ep: client.endpoint,
        token_cred: token_cred.clone(),
        verified_before_lock: verified_tok,
        public_rejected_in_on_lock: AtomicBool::new(false),
        token_rejected_in_on_lock: AtomicBool::new(false),
        recheck_rejected_in_on_lock: AtomicBool::new(false),
    });
    let _guard = server
        .fabric
        .register_service_handler(
            ServiceChannelName::new("lock-probe/v1").expect("name"),
            Arc::downgrade(&probe) as std::sync::Weak<dyn NodeServiceHandler>,
        )
        .expect("register probe");

    server.fabric.lock().await.expect("lock server");
    assert!(
        probe.public_rejected_in_on_lock.load(Ordering::Acquire),
        "Public admission must already fail closed inside on_lock()"
    );
    assert!(
        probe.token_rejected_in_on_lock.load(Ordering::Acquire),
        "AccessToken admission must already fail closed inside on_lock()"
    );
    assert!(
        probe.recheck_rejected_in_on_lock.load(Ordering::Acquire),
        "is_verified_blind_caller_authorized_with_policy must fail closed inside on_lock()"
    );

    // After lock(), Public and AccessToken admission continue failing closed.
    assert_eq!(
        server.fabric.verify_blind_admission_with_policy(
            &BlindAdmissionCredentialV1::Public,
            client.endpoint,
            None,
            [0x11; 32],
            [0x22; 32],
            BlindCustodianAccessPolicy::Public,
            BlindAccessTokenScope::PushAgent,
        ),
        Err(BlindAdmissionError::Unauthorized)
    );
    assert_eq!(
        server.fabric.verify_blind_admission_with_policy(
            &token_cred,
            client.endpoint,
            None,
            [0x11; 32],
            [0x22; 32],
            BlindCustodianAccessPolicy::WhitelistOnly,
            BlindAccessTokenScope::PushAgent,
        ),
        Err(BlindAdmissionError::Unauthorized)
    );
    assert!(
        !server
            .fabric
            .is_verified_blind_caller_authorized_with_policy(
                VerifiedBlindCaller::Public {
                    source_endpoint: client.endpoint,
                    source_subnet: None,
                },
                BlindCustodianAccessPolicy::Public,
                BlindAccessTokenScope::PushAgent,
            )
    );
}

#[tokio::test]
async fn anchored_cursor_with_start_at_tail_preserves_inflight_and_downgrades_queued_live_items() {
    let env = Arc::new(DeterministicEnv::new(90, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x90; 32]),
        1,
        90,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x91; 32]),
        2,
        91,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let tok = custodian
        .fabric
        .create_scoped_blind_access_token(
            "AnchorTest".to_owned(),
            None,
            BlindAccessTokenScope::FullCustodian,
        )
        .await
        .expect("token");
    let cfg = DedicatedBlindNodeConfig::from_connection_uri(&tok.connection_uri).expect("parse");
    sender
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![cfg],
            dedicated_only: false,
            auto_blind_file_max_mb: 16,
        });

    let (mb_anchor, watch_anchor) = make_mailbox_and_watch(900);
    let mut boot_epoch = NonZeroU64::MIN;
    for i in 1..=3u8 {
        match sender
            .fabric
            .drop_put_blind(
                custodian.endpoint,
                &mb_anchor,
                BlindPayloadV1::NotifyHint(vec![i; 24]),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put anchor item")
        {
            DropPutDecision::Accepted {
                custodian_boot_epoch,
                ..
            } => boot_epoch = custodian_boot_epoch,
            other => panic!("expected Accepted, got {other:?}"),
        }
    }

    // 1. Anchored cursor matching current boot_epoch with `start_at_tail: true` MUST replay
    //    in-flight items (seq=2, seq=3) instead of dropping them!
    let mut obs = sender
        .fabric
        .open_external_blind_observer_stream(
            custodian.endpoint,
            vec![(
                watch_anchor.clone(),
                DropCursorState::Anchored {
                    custodian_boot_epoch: boot_epoch,
                    last_seq: 1,
                },
                DropSubDeliveryMode::InlineUpTo(4096),
                true,
            )],
            None,
            true,
        )
        .await
        .expect("open anchored start_at_tail observer");
    let ev2 = tokio::time::timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("seq 2 timeout")
        .expect("seq 2");
    let ev3 = tokio::time::timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("seq 3 timeout")
        .expect("seq 3");
    assert_eq!(ev2.seq.get(), 2);
    assert_eq!(ev3.seq.get(), 3);
    assert!(ev2.envelope.is_some() && ev3.envelope.is_some());
    drop(obs);

    // 2. Queued live Item frame in local observer raw_rx MUST be downgraded to Notify when
    //    add_or_update_watches switches the bucket from Full to NotifyOnly!
    let (mb_fill, watch_fill) = make_mailbox_and_watch(901);
    let (mb_down, watch_down) = make_mailbox_and_watch(902);
    for i in 0..260usize {
        assert!(matches!(
            sender
                .fabric
                .drop_put_blind(
                    custodian.endpoint,
                    &mb_fill,
                    BlindPayloadV1::NotifyHint(format!("fill-{i:04}").into_bytes()),
                    DropTtlMs::default_ttl(),
                )
                .await
                .expect("put fill"),
            DropPutDecision::Accepted { .. }
        ));
    }
    let mut local_obs = custodian
        .fabric
        .subscribe_local_custodian_observer(vec![
            (
                watch_fill,
                DropCursorState::Fresh,
                DropSubDeliveryMode::Full,
                false,
            ),
            (
                watch_down.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::Full,
                true,
            ),
        ])
        .await
        .expect("open local obs for queued downgrade");
    // Allow initial backlog (260 items) to saturate the 256-slot event_rx so raw_rx is paused.
    tokio::time::sleep(Duration::from_millis(40)).await;
    // Deposit a live item into mb_down while subscribed as Full -> queued in raw_rx as Item!
    assert!(matches!(
        sender
            .fabric
            .drop_put_blind(
                custodian.endpoint,
                &mb_down,
                BlindPayloadV1::NotifyHint(b"queued-full-item".to_vec()),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put live full item"),
        DropPutDecision::Accepted { .. }
    ));
    // Now downgrade mb_down to NotifyOnly BEFORE draining event_rx!
    local_obs
        .add_or_update_watches(vec![(
            watch_down,
            DropCursorState::Anchored {
                custodian_boot_epoch: boot_epoch,
                last_seq: 0,
            },
            DropSubDeliveryMode::NotifyOnly,
            false,
        )])
        .await
        .expect("downgrade mb_down to NotifyOnly");

    let mut saw_mb_down = None;
    for _ in 0..261 {
        let ev = tokio::time::timeout(Duration::from_secs(2), local_obs.recv())
            .await
            .expect("drain timeout")
            .expect("event");
        if ev.bucket == mb_down.mailbox_id {
            saw_mb_down = Some(ev);
        }
    }
    let down_ev = saw_mb_down.expect("must receive mb_down event");
    assert_eq!(down_ev.seq.get(), 1);
    assert!(
        down_ev.envelope.is_none(),
        "already-queued live Item MUST be downgraded to Notify after mode switch to NotifyOnly"
    );
}

#[tokio::test]
async fn external_observer_chunks_large_add_buckets_and_surfaces_dead_shard_loss() {
    let env = Arc::new(DeterministicEnv::new(95, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x95; 32]),
        1,
        95,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let observer = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x96; 32]),
        2,
        96,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x97; 32]),
        3,
        97,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // 1. Add 511 Anchored watches via add_or_update_buckets on a single shard (> 128 KiB if
    //    sent unchunked!). Chunking keeps every AddBuckets control frame < 128 KiB on 1 shard.
    let (_mb0, watch0) = make_mailbox_and_watch(1000);
    let mut obs = observer
        .fabric
        .open_external_blind_observer_stream(
            custodian.endpoint,
            vec![(
                watch0,
                DropCursorState::Fresh,
                DropSubDeliveryMode::NotifyOnly,
                true,
            )],
            None,
            true,
        )
        .await
        .expect("open 1-bucket observer");
    let boot_epoch = obs.custodian_boot_epoch();

    let mut extra_keys = Vec::with_capacity(MAX_DROP_BUCKETS_PER_STREAM - 1);
    let mut anchored_specs: Vec<ExternalBlindWatchSpec> =
        Vec::with_capacity(MAX_DROP_BUCKETS_PER_STREAM - 1);
    for i in 0..(MAX_DROP_BUCKETS_PER_STREAM - 1) {
        let (mb, watch) = make_mailbox_and_watch(u16::try_from(1001 + i).expect("u16"));
        extra_keys.push(mb);
        anchored_specs.push((
            watch,
            DropCursorState::Anchored {
                custodian_boot_epoch: boot_epoch,
                last_seq: 0,
            },
            DropSubDeliveryMode::InlineUpTo(4096),
            true,
        ));
    }
    obs.add_or_update_buckets(anchored_specs)
        .await
        .expect("chunked 511 Anchored AddBuckets must succeed under 128 KiB control frame cap");
    assert_eq!(obs.shard_count().await, 1);

    // Deposit to the last bucket added in the final chunk -> delivered live!
    let last_mb = extra_keys.last().expect("last mb");
    let last_env = seal_hint_with_pow(last_mb, vec![0xEE; 24]);
    assert!(matches!(
        send_raw_drop_put(&sender, custodian.endpoint, last_env).await,
        BlindDropPutResp::Ok { .. }
    ));
    let ev = tokio::time::timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("last chunk bucket timeout")
        .expect("last chunk bucket ev");
    assert_eq!(ev.bucket, last_mb.mailbox_id);
    assert!(ev.envelope.is_some());
    drop(obs);

    // 2. Dead shard holding surviving buckets MUST return an explicit error instead of Ok(())!
    let (_mb_a, watch_a) = make_mailbox_and_watch(2000);
    let (_mb_b, watch_b) = make_mailbox_and_watch(2001);
    let obs2 = observer
        .fabric
        .open_external_blind_observer_stream(
            custodian.endpoint,
            vec![
                (
                    watch_a.clone(),
                    DropCursorState::Fresh,
                    DropSubDeliveryMode::NotifyOnly,
                    true,
                ),
                (
                    watch_b,
                    DropCursorState::Fresh,
                    DropSubDeliveryMode::NotifyOnly,
                    true,
                ),
            ],
            None,
            true,
        )
        .await
        .expect("open 2-bucket obs");
    // Terminate the custodian stream so the shard dies with {mb_a, mb_b} tracked.
    custodian
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while obs2.is_alive().await {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Re-enable custodian and try updating only watch_a -> MUST return Err because watch_b lost coverage!
    custodian
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Active);
    let err = obs2
        .add_or_update_buckets(vec![(
            watch_a,
            DropCursorState::Fresh,
            DropSubDeliveryMode::InlineUpTo(4096),
            true,
        )])
        .await
        .expect_err("dead shard with surviving bucket must surface explicit error");
    assert!(matches!(err, FabricError::Transport(_)));
}

#[tokio::test]
async fn domain_barrier_blocks_notify_hints_and_service_stream_handles_lock_cancel() {
    let env = Arc::new(DeterministicEnv::new(98, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x98; 32]),
        1,
        98,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let alice = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x99; 32]),
        2,
        99,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let bob = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x9A; 32]),
        3,
        100,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let carol = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x9B; 32]),
        4,
        101,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    exchange_user_controls(&[&alice, &bob, &carol]).await;
    let parent_dom = AccessDomainId::from_bytes([0xD1; 32]);
    let child_dom = AccessDomainId::from_bytes([0xD2; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_dom,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create parent");
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: child_dom,
            parent_domain: Some(parent_dom),
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create managed child");

    alice
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![DedicatedBlindNodeConfig {
                endpoint: custodian.endpoint,
                addrs: Vec::new(),
                token: None,
                label: None,
            }],
            dedicated_only: true,
            auto_blind_file_max_mb: 16,
        });

    // Before parent revocation, notify hint deposit into child_dom succeeds.
    assert!(matches!(
        alice
            .fabric
            .drop_put_notify_hint(
                custodian.endpoint,
                child_dom,
                bob.user.user_id(),
                b"before-barrier".to_vec(),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put before barrier"),
        DropPutDecision::Accepted { .. }
    ));

    // Revoke Carol from parent_dom WITHOUT rotating child_dom -> activates domain barrier!
    alice
        .fabric
        .apply_domain_control(
            parent_dom,
            DomainControlOp::RemoveMember {
                user: carol.user.user_id(),
            },
        )
        .await
        .expect("remove carol from parent");

    assert!(
        matches!(
            alice
                .fabric
                .drop_put_notify_hint(
                    custodian.endpoint,
                    child_dom,
                    bob.user.user_id(),
                    b"blocked-by-barrier".to_vec(),
                    DropTtlMs::default_ttl(),
                )
                .await,
            Err(FabricError::Unauthorized)
        ),
        "drop_put_notify_hint must fail closed when domain barrier is active"
    );
    assert!(
        matches!(
            alice
                .fabric
                .deposit_notify_hint_blind(
                    child_dom,
                    bob.user.user_id(),
                    b"blocked-by-barrier".to_vec(),
                    DropTtlMs::default_ttl(),
                )
                .await,
            Err(FabricError::Unauthorized)
        ),
        "deposit_notify_hint_blind must fail closed when domain barrier is active"
    );

    // Locked node cannot open outbound service streams.
    alice.fabric.lock().await.expect("lock alice");
    assert!(matches!(
        alice
            .fabric
            .open_service_stream(
                custodian.endpoint,
                &ServiceChannelName::new("blind-push/v1").expect("name"),
            )
            .await,
        Err(FabricError::Unauthorized)
    ));
}

#[tokio::test]
async fn external_observer_survives_in_flight_item_during_live_mode_downgrade_and_still_rejects_post_ack_violation()
 {
    let env = Arc::new(DeterministicEnv::new(105, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let observer = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA5; 32]),
        1,
        105,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let (mb_target, watch_target) = make_mailbox_and_watch(1050);
    let bucket_id = mb_target.mailbox_id;
    let in_flight_env = seal_hint_with_pow(&mb_target, vec![0x44; 48]);
    let post_ack_env = seal_hint_with_pow(&mb_target, vec![0x55; 48]);

    let mock_ep = EndpointId::from_bytes([0xEE; 32]);
    let mock_net = hub.register_endpoint(mock_ep);
    let (send_post_ack_tx, send_post_ack_rx) = tokio::sync::oneshot::channel::<()>();

    let in_flight_clone = in_flight_env.clone();
    let post_ack_clone = post_ack_env.clone();
    let server_task = tokio::spawn(async move {
        let Some(conn) = mock_net.accept_connection().await else {
            return;
        };
        let Some(stream) = conn.accept_bi().await else {
            return;
        };
        let _preamble = stream.recv_frame().await;
        let chal = BlindDropSubChallenge { nonce: [0x6B; 32] };
        let _ = stream
            .send_frame(Bytes::from(chal.to_canonical_bytes()))
            .await;
        let _sub_req = stream.recv_frame().await;
        let hello_initial = DropStreamFrame::Hello {
            custodian_boot_epoch: NonZeroU64::MIN,
            watermarks: vec![DropBucketWatermark {
                bucket: bucket_id,
                range: DropBucketRange::Empty { latest_seq: 0 },
            }],
        };
        let _ = stream
            .send_frame(Bytes::from(hello_initial.to_canonical_bytes()))
            .await;

        // Wait until the observer sends its live downgrade AddBuckets(NotifyOnly).
        let _add_buckets = stream.recv_frame().await;

        // 1. Legitimate in-flight Item dispatched BEFORE the custodian processed AddBuckets.
        let in_flight_frame = DropStreamFrame::Item {
            bucket: bucket_id,
            seq: NonZeroU64::MIN,
            envelope: Box::new(in_flight_clone),
        };
        let _ = stream
            .send_frame(Bytes::from(in_flight_frame.to_canonical_bytes()))
            .await;

        // 2. Custodian now acknowledges AddBuckets(NotifyOnly) with Hello, then sends a Notify.
        let hello_ack = DropStreamFrame::Hello {
            custodian_boot_epoch: NonZeroU64::MIN,
            watermarks: vec![DropBucketWatermark {
                bucket: bucket_id,
                range: DropBucketRange::Empty { latest_seq: 1 },
            }],
        };
        let _ = stream
            .send_frame(Bytes::from(hello_ack.to_canonical_bytes()))
            .await;

        let notify_frame = DropStreamFrame::Notify {
            bucket: bucket_id,
            seq: NonZeroU64::new(2).expect("seq 2"),
            pin_id: node_substrate::RecordId::from_bytes([0x77; 32]),
            byte_len: u32::try_from(post_ack_clone.to_canonical_bytes().len()).expect("u32"),
        };
        let _ = stream
            .send_frame(Bytes::from(notify_frame.to_canonical_bytes()))
            .await;

        // 3. After caller confirms healthy post-ack Notify delivery, send a violating post-ack Item.
        let _ = send_post_ack_rx.await;
        let violating_frame = DropStreamFrame::Item {
            bucket: bucket_id,
            seq: NonZeroU64::new(3).expect("seq 3"),
            envelope: Box::new(post_ack_clone),
        };
        let _ = stream
            .send_frame(Bytes::from(violating_frame.to_canonical_bytes()))
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame()).await;
        stream.close().await;
        conn.close().await;
    });

    let mut obs = observer
        .fabric
        .open_external_blind_observer_stream(
            mock_ep,
            vec![(
                watch_target.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::Full,
                false,
            )],
            None,
            true,
        )
        .await
        .expect("open observer");

    // Trigger live downgrade Full -> NotifyOnly.
    obs.add_or_update_buckets(vec![(
        watch_target,
        DropCursorState::Fresh,
        DropSubDeliveryMode::NotifyOnly,
        true,
    )])
    .await
    .expect("downgrade to NotifyOnly");

    // In-flight Item MUST NOT tear down the shard, and MUST be locally downgraded to envelope=None.
    let ev1 = tokio::time::timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("ev1 timeout")
        .expect("in-flight item must survive downgrade");
    assert_eq!(ev1.bucket, bucket_id);
    assert_eq!(ev1.seq.get(), 1);
    assert!(
        ev1.envelope.is_none(),
        "in-flight Item during Full -> NotifyOnly downgrade must be locally downgraded to NotifyOnly"
    );
    assert!(obs.is_alive().await);

    // Post-ack Notify succeeds on the same healthy shard.
    let ev2 = tokio::time::timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("ev2 timeout")
        .expect("post-ack notify");
    assert_eq!(ev2.bucket, bucket_id);
    assert_eq!(ev2.seq.get(), 2);
    assert!(ev2.envelope.is_none());
    assert!(obs.is_alive().await);

    // Post-ack violating Item MUST fail closed and disconnect the shard.
    let _ = send_post_ack_tx.send(());
    let ev3 = tokio::time::timeout(Duration::from_secs(2), obs.recv())
        .await
        .expect("disconnect timeout");
    assert!(
        ev3.is_none(),
        "post-ack Item violating NotifyOnly must tear down shard fail-closed, got {ev3:?}"
    );
    assert!(!obs.is_alive().await);
    let _ = server_task.await;
}

#[tokio::test]
async fn local_custodian_observer_prunes_pending_backlog_on_remove_and_update() {
    let env = Arc::new(DeterministicEnv::new(106, 1_700_000_000_000));
    let hub = InMemoryNetHub::new();
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA6; 32]),
        1,
        106,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let sender = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA7; 32]),
        2,
        107,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // Issue a privileged token for sender so 272+ puts burst cleanly without hitting public PoW limits.
    let tok = custodian
        .fabric
        .create_scoped_blind_access_token(
            "BacklogPrune".to_owned(),
            None,
            BlindAccessTokenScope::FullCustodian,
        )
        .await
        .expect("backlog token");
    let cfg = DedicatedBlindNodeConfig::from_connection_uri(&tok.connection_uri).expect("parse");
    sender
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![cfg],
            dedicated_only: false,
            auto_blind_file_max_mb: 16,
        });

    const CHANNEL_CAP: usize = 256;
    let (mb_first, watch_first) = make_mailbox_and_watch(1060);
    let (mb_second, watch_second) = make_mailbox_and_watch(1061);
    let ((mb_a, watch_a), (mb_b, watch_b)) = if mb_first.mailbox_id < mb_second.mailbox_id {
        ((mb_first, watch_first), (mb_second, watch_second))
    } else {
        ((mb_second, watch_second), (mb_first, watch_first))
    };
    let total_a = CHANNEL_CAP + 16;
    for i in 0..total_a {
        let hint = format!("a-backlog-{i}").into_bytes();
        assert!(matches!(
            sender
                .fabric
                .drop_put_blind(
                    custodian.endpoint,
                    &mb_a,
                    BlindPayloadV1::NotifyHint(hint),
                    DropTtlMs::default_ttl(),
                )
                .await
                .expect("put mb_a"),
            DropPutDecision::Accepted { .. }
        ));
    }
    for i in 0..8usize {
        let hint = format!("b-backlog-{i}").into_bytes();
        assert!(matches!(
            sender
                .fabric
                .drop_put_blind(
                    custodian.endpoint,
                    &mb_b,
                    BlindPayloadV1::NotifyHint(hint),
                    DropTtlMs::default_ttl(),
                )
                .await
                .expect("put mb_b"),
            DropPutDecision::Accepted { .. }
        ));
    }

    // Subscribe to both mb_a and mb_b in Full mode WITHOUT draining event_rx yet so
    // `pending_backlog` holds queued items for both buckets behind the bounded channel.
    let mut local_obs = custodian
        .fabric
        .subscribe_local_custodian_observer(vec![
            (
                watch_a.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::Full,
                false,
            ),
            (
                watch_b.clone(),
                DropCursorState::Fresh,
                DropSubDeliveryMode::Full,
                false,
            ),
        ])
        .await
        .expect("subscribe local observer");

    // Let the observer task fill `event_tx` to capacity while remaining mb_a + mb_b entries sit
    // in `pending_backlog`.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Remove mb_a and update mb_b to NotifyOnly + start_at_tail=true BEFORE draining.
    local_obs
        .remove_buckets(vec![mb_a.mailbox_id])
        .await
        .expect("remove mb_a");
    local_obs
        .add_or_update_watches(vec![(
            watch_b,
            DropCursorState::Fresh,
            DropSubDeliveryMode::NotifyOnly,
            true,
        )])
        .await
        .expect("update mb_b to NotifyOnly tail");

    // Deposit a fresh live item to mb_b; it must arrive promptly as NotifyOnly (`envelope: None`)
    // without first draining stale pruned backlog for mb_a or mb_b.
    assert!(matches!(
        sender
            .fabric
            .drop_put_blind(
                custodian.endpoint,
                &mb_b,
                BlindPayloadV1::NotifyHint(b"b-live-after-update".to_vec()),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put live mb_b"),
        DropPutDecision::Accepted { .. }
    ));

    let mut seen_a = 0usize;
    let mut seen_b_historical = 0usize;
    let mut saw_b_live_notify = false;
    while let Ok(Some(ev)) =
        tokio::time::timeout(Duration::from_millis(200), local_obs.recv()).await
    {
        if ev.bucket == mb_a.mailbox_id {
            seen_a += 1;
        } else if ev.bucket == mb_b.mailbox_id {
            if ev.seq.get() <= 8 {
                seen_b_historical += 1;
            } else {
                assert_eq!(ev.seq.get(), 9);
                assert!(
                    ev.envelope.is_none(),
                    "updated mb_b live event must obey NotifyOnly mode"
                );
                saw_b_live_notify = true;
                break;
            }
        }
    }
    assert!(
        seen_a <= CHANNEL_CAP,
        "pruned mb_a pending_backlog items must not be delivered after remove (seen_a={seen_a}, cap={CHANNEL_CAP})"
    );
    assert_eq!(
        seen_b_historical, 0,
        "pruned mb_b historical backlog items must not be delivered after AddOrUpdate(NotifyOnly, tail)"
    );
    assert!(
        saw_b_live_notify,
        "live NotifyOnly event on mb_b must be delivered cleanly"
    );
}
