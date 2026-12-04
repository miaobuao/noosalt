//! Deterministic simulation tests (DST) for `BlindPushAgentComponent`, `PushClientComponent`,
//! version-gated sealed `ServiceKv` storage, co-located zero-dial observers, remote `> 512`
//! sharding, `k=3` dedup + 3s coalescing, anti-abuse quotas, live token revocation, lock/unlock
//! teardown & recovery, and fail-closed client routing.
#![cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use blind_push::{
    BLIND_PUSH_SERVICE_NS, BlindPushAgentComponent, BlindPushChallengeV1, BlindPushRpcReq,
    BlindPushRpcResp, HintKind, MAX_PUSH_INLINE_ENVELOPE_BYTES, MemoryPushDelivery,
    NotificationHintV1, OBSERVER_HEALTH_CHECK_INTERVAL_MS, PUSH_BUCKET_HINT_SMALL_BYTES,
    PUSH_BUCKET_TICKLE_BYTES, PUSH_REGISTRATION_TTL_MS, PrivatePushAgentInvite,
    PublicPushAgentRecord, PushAgentError, PushAgentPolicy, PushAgentQuotas, PushClientComponent,
    PushClientConfig, PushClientError, PushClientStatus, PushDeliveryFuture, PushDeliveryOutcome,
    PushDeliveryPort, PushDeliveryRequest, PushDeliveryTargetV1, PushFrameV1, PushMailboxWatchV1,
    PushRejectReason, PushTargetRule, blind_push_service_channel_name,
    decrypt_stripped_notify_hint, decrypt_webpush_aes128gcm, derive_p256_secret_from_seed,
    load_active_push_registrations, load_active_push_tombstones, p256_public_key_uncompressed,
    push_register_op_digest, push_unregister_op_digest, solve_push_pow,
    verify_vapid_authorization_header,
};
use bytes::Bytes;
use node_substrate::hal::{AlpnId, HalError, KvNamespace, KvWriteOp, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, DeviceIdentity, EndpointId, EnvPort, LocalNode, NodeError, PhaseSecret,
    SpaceId, UserId, UserIdentity, WireValue, encode_storage_version,
};
use peer_fabric::{
    BlindAccessTokenScope, BlindAdmissionCredentialV1, BlindCipherEnvelopeV1,
    BlindClientRoutingPolicy, BlindDropCustodianMode, BlindDropPutReq, BlindDropPutResp,
    BlindDropStreamKind, BlindDropSubChallenge, BlindMailboxKeys, BlindPayloadV1,
    ConnectionPreambleV1, DedicatedBlindNodeConfig, DelegatedMailboxWatch, DomainGenesisSpec,
    DropStreamFrame, DropSubDeliveryMode, DropTtlMs, FabricCeremonies, FabricDataPlane,
    FabricFuture, FabricNode, NodeServiceHandler, PeerCaps, ProtocolFlags, SPACEKERNEL_ALPN,
    ServiceInboundPool, ServiceStreamContext, StorageClass, derive_notify_blind_mailbox,
    solve_first_write_pow,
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

fn make_ua_target(tag: u8, path_suffix: &str) -> (p256::SecretKey, [u8; 16], PushDeliveryTargetV1) {
    let sk = derive_p256_secret_from_seed(&[tag; 32], b"dst-ua-key").expect("ua sk");
    let pk = p256_public_key_uncompressed(&sk.public_key()).expect("ua pk");
    let auth = [tag.wrapping_add(11).max(1); 16];
    let target = PushDeliveryTargetV1 {
        endpoint: format!("https://fcm.googleapis.com/fcm/send/{path_suffix}"),
        p256dh: pk,
        auth,
        use_vapid: true,
    };
    (sk, auth, target)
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

async fn send_raw_rpc(
    client_fabric: &FabricNode,
    agent_endpoint: EndpointId,
    build_req: impl FnOnce(BlindPushChallengeV1) -> BlindPushRpcReq,
) -> BlindPushRpcResp {
    let ch = blind_push_service_channel_name().expect("channel");
    let (conn, stream) = client_fabric
        .open_service_stream(agent_endpoint, &ch)
        .await
        .expect("open service stream");
    let first = stream
        .recv_frame_bounded(64 * 1024)
        .await
        .expect("recv first")
        .expect("first frame");
    if let Ok(resp) = BlindPushRpcResp::from_canonical_bytes(&first) {
        stream.close().await;
        conn.close().await;
        return resp;
    }
    let challenge = BlindPushChallengeV1::from_canonical_bytes(&first).expect("challenge");
    let req = build_req(challenge);
    stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send req");
    let resp_raw = stream
        .recv_frame_bounded(64 * 1024)
        .await
        .expect("recv resp")
        .expect("resp frame");
    stream.close().await;
    conn.close().await;
    BlindPushRpcResp::from_canonical_bytes(&resp_raw).expect("decode resp")
}

async fn put_raw_envelope_to_custodian(
    client_local: &LocalNode,
    custodian: EndpointId,
    envelope: BlindCipherEnvelopeV1,
) {
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = client_local
        .raw_net()
        .connect(custodian, alpn)
        .await
        .expect("connect custodian");
    let stream = conn.open_bi().await.expect("open bi");
    stream
        .send_frame(Bytes::from(
            ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::Put).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let req = BlindDropPutReq {
        envelope: Box::new(envelope),
        ttl_ms: DropTtlMs::default_ttl(),
        credential: BlindAdmissionCredentialV1::Public,
    };
    stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send put req");
    let resp_raw = stream
        .recv_frame_bounded(64 * 1024)
        .await
        .expect("recv put resp")
        .expect("put resp frame");
    let resp = BlindDropPutResp::from_canonical_bytes(&resp_raw).expect("decode put resp");
    assert!(
        matches!(resp, BlindDropPutResp::Ok { .. }),
        "unexpected put resp: {resp:?}"
    );
    stream.close().await;
    conn.close().await;
}

async fn wait_until(mut cond: impl FnMut() -> bool) {
    for _ in 0..200 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(cond(), "timed out waiting for DST condition");
}

#[tokio::test]
async fn storage_version_gate_enforces_v1_too_new_and_unversioned_non_empty() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(101, 1_750_000_000_000));
    let user = UserIdentity::from_seed([0x01; 32]);

    // 1. VersionTooNew (v2) fails closed BEFORE creating VAPID seed or registering handler.
    let node_v2 = TestNode::boot(
        &hub,
        user.clone(),
        1,
        1,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let v2 = NonZeroU64::new(2).expect("nz");
    node_v2
        .store
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Service(BLIND_PUSH_SERVICE_NS),
            key: b"meta/storage_version_v1".to_vec(),
            value: Bytes::copy_from_slice(&encode_storage_version(v2)),
        }])
        .await
        .expect("stamp v2");
    let err = BlindPushAgentComponent::start(
        Arc::clone(&node_v2.fabric),
        PushAgentPolicy::private_default("mailto:ops@example.org"),
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .err()
    .expect("v2 store must fail closed");
    assert!(matches!(
        err,
        PushAgentError::Node(NodeError::Hal(HalError::VersionTooNew {
            found: Some(f),
            ..
        })) if f == v2
    ));

    // 2. Non-empty namespace missing version key fails closed as Corrupt.
    let node_corrupt = TestNode::boot(
        &hub,
        user,
        2,
        2,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    node_corrupt
        .store
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Service(BLIND_PUSH_SERVICE_NS),
            key: b"agent/reg/orphan".to_vec(),
            value: Bytes::from_static(b"junk"),
        }])
        .await
        .expect("seed orphan");
    let err_corrupt = BlindPushAgentComponent::start(
        Arc::clone(&node_corrupt.fabric),
        PushAgentPolicy::private_default("mailto:ops@example.org"),
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .err()
    .expect("unversioned non-empty service store must fail closed");
    assert!(matches!(
        err_corrupt,
        PushAgentError::Node(NodeError::Hal(HalError::Corrupt(_)))
    ));
}

#[tokio::test]
async fn vapid_seed_survives_off_lock_and_reboot_and_anti_rollback_30_day_ttl() {
    let hub = InMemoryNetHub::new();
    let t0 = 1_750_000_000_000u64;
    let env = Arc::new(DeterministicEnv::new(102, t0));
    let agent_user = UserIdentity::from_seed([0x10; 32]);
    let client_user = UserIdentity::from_seed([0x11; 32]);

    let agent_node = TestNode::boot(
        &hub,
        agent_user,
        10,
        10,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client_node = TestNode::boot(
        &hub,
        client_user,
        11,
        11,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 4;
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        policy.clone(),
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start agent");
    let vapid_pk = agent.vapid_public_key().expect("vapid pk");

    // Switching mode to Off zeroizes in-memory VAPID key WITHOUT deleting persisted seed.
    agent
        .set_policy(PushAgentPolicy::off())
        .await
        .expect("set off");
    assert_eq!(agent.vapid_public_key(), None);
    agent.set_policy(policy.clone()).await.expect("re-enable");
    assert_eq!(agent.vapid_public_key(), Some(vapid_pk));

    // Register client at T0.
    let (_sk, _auth, target) = make_ua_target(21, "ttl-test");
    let (_keys, watch) = make_mailbox_and_watch(1);
    let watches = vec![PushMailboxWatchV1 {
        watch,
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];
    let reg_id = [0x31; 16];
    let resp = send_raw_rpc(&client_node.fabric, agent_node.endpoint, |ch| {
        let digest = push_register_op_digest(reg_id, 1, &target, false, &watches, &[]);
        let pow = solve_push_pow(
            agent_node.endpoint,
            client_node.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 1,
            target: target.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert!(matches!(resp, BlindPushRpcResp::Registered { .. }));
    assert_eq!(agent.active_registration_count(), 1);
    drop(agent);

    // 1. Reboot at T0 + 10 days: VAPID key & registration survive intact!
    let ten_days_ms = 10 * 24 * 60 * 60 * 1000u64;
    let env_10d = Arc::new(DeterministicEnv::new(103, t0 + ten_days_ms));
    let rebooted_10d = agent_node
        .reboot(&hub, StorageClass::AlwaysOn, Arc::clone(&env_10d), true)
        .await;
    let agent_10d = BlindPushAgentComponent::start(
        Arc::clone(&rebooted_10d.fabric),
        policy.clone(),
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("restart at +10d");
    assert_eq!(agent_10d.vapid_public_key(), Some(vapid_pk));
    assert_eq!(agent_10d.active_registration_count(), 1);
    drop(agent_10d);

    // 2. Anti-rollback wall clock: reboot with clock jumped BACKWARD 50 days -> expiry clamped to
    //    `now_wall + 30d` instead of remaining `T0 + 30d = now + 80d`!
    let fifty_days_ms = 50 * 24 * 60 * 60 * 1000u64;
    let rolled_back_wall = t0 - fifty_days_ms;
    let env_back = Arc::new(DeterministicEnv::new(104, rolled_back_wall));
    let rebooted_back = rebooted_10d
        .reboot(&hub, StorageClass::AlwaysOn, Arc::clone(&env_back), true)
        .await;
    let loaded = load_active_push_registrations(&rebooted_back.local, rolled_back_wall)
        .await
        .expect("load active with anti-rollback");
    assert_eq!(loaded.len(), 1);
    assert_eq!(
        loaded[0].expires_at_wall_ms,
        rolled_back_wall + PUSH_REGISTRATION_TTL_MS,
        "anti-rollback clamp MUST cap expiry to now + 30 days"
    );

    // 3. Reboot at T0 + 31 days: expired registration is pruned automatically while VAPID stays.
    let thirty_one_days_ms = 31 * 24 * 60 * 60 * 1000u64;
    let env_31d = Arc::new(DeterministicEnv::new(105, t0 + thirty_one_days_ms));
    let rebooted_31d = rebooted_10d
        .reboot(&hub, StorageClass::AlwaysOn, Arc::clone(&env_31d), true)
        .await;
    let agent_31d = BlindPushAgentComponent::start(
        Arc::clone(&rebooted_31d.fabric),
        policy,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("restart at +31d");
    assert_eq!(agent_31d.vapid_public_key(), Some(vapid_pk));
    assert_eq!(
        agent_31d.active_registration_count(),
        0,
        "expired registration (>30d) must be pruned on reboot"
    );
}

#[tokio::test]
async fn colocated_local_observer_zero_dial_end_to_end_hint_and_notify_only_isolation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(201, 1_755_000_000_000));
    let agent_user = UserIdentity::from_seed([0x20; 32]);
    let client_a_user = UserIdentity::from_seed([0x21; 32]);
    let client_b_user = UserIdentity::from_seed([0x22; 32]);

    let agent_node = TestNode::boot(
        &hub,
        agent_user,
        20,
        20,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client_a = TestNode::boot(
        &hub,
        client_a_user,
        21,
        21,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let client_b = TestNode::boot(
        &hub,
        client_b_user,
        22,
        22,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let delivery = Arc::new(MemoryPushDelivery::new());
    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 4;
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        policy,
        Arc::clone(&delivery) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent");
    let vapid_pk = agent.vapid_public_key().expect("vapid pk");

    let domain = AccessDomainId::from_bytes([0x61; 32]);
    let phase_secret = PhaseSecret::from_bytes([0x62; 32]);
    let recipient = UserId::from_bytes([0x63; 32]);
    let notify_keys = derive_notify_blind_mailbox(domain, &phase_secret, recipient);
    let (_, notify_watch_full) =
        peer_fabric::derive_domain_notify_watch(domain, &phase_secret, recipient);
    let _ = notify_watch_full;
    let (notify_watch, _) =
        peer_fabric::derive_domain_notify_watch(domain, &phase_secret, recipient);

    // Client A registers with preview enabled (`InlineUpTo(1536)`).
    let (ua_sk_a, auth_a, target_a) = make_ua_target(31, "client-a-preview");
    let watch_a = vec![PushMailboxWatchV1 {
        watch: notify_watch.clone(),
        delivery_mode: DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES),
    }];
    let reg_a = [0xA1; 16];
    let resp_a = send_raw_rpc(&client_a.fabric, agent_node.endpoint, |ch| {
        let hints = vec![agent_node.endpoint];
        let digest = push_register_op_digest(reg_a, 1, &target_a, true, &watch_a, &hints);
        let pow = solve_push_pow(
            agent_node.endpoint,
            client_a.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: reg_a,
            revision: 1,
            target: target_a.clone(),
            preview_enabled: true,
            watches: watch_a.clone(),
            custodian_hints: hints,
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert!(matches!(resp_a, BlindPushRpcResp::Registered { .. }));

    // Client B registers watching the EXACT SAME mailbox with `preview_enabled = false` (`NotifyOnly`).
    let (ua_sk_b, auth_b, target_b) = make_ua_target(32, "client-b-notify-only");
    let watch_b = vec![PushMailboxWatchV1 {
        watch: notify_watch,
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];
    let reg_b = [0xB2; 16];
    let resp_b = send_raw_rpc(&client_b.fabric, agent_node.endpoint, |ch| {
        let hints = vec![agent_node.endpoint];
        let digest = push_register_op_digest(reg_b, 1, &target_b, false, &watch_b, &hints);
        let pow = solve_push_pow(
            agent_node.endpoint,
            client_b.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: reg_b,
            revision: 1,
            target: target_b.clone(),
            preview_enabled: false,
            watches: watch_b.clone(),
            custodian_hints: hints,
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert!(matches!(resp_b, BlindPushRpcResp::Registered { .. }));

    // Co-located local custodian observer MUST be active with ZERO self-dials!
    assert!(agent.has_local_observer());
    assert_eq!(
        hub.streams_opened_count(agent_node.endpoint, agent_node.endpoint),
        0,
        "co-located local observer MUST NOT open any network stream to itself"
    );

    // Deposit a real `NotificationHintV1` sealed inside `BlindCipherEnvelopeV1` into the local custodian.
    let hint = NotificationHintV1::new(
        [0x77; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Product Design".to_owned(),
        Some("reviews".to_owned()),
        "Carol".to_owned(),
        "Looks great, ship it!".to_owned(),
        Some("/spaces/6161/chat/reviews".to_owned()),
    )
    .expect("valid hint");
    let _ = client_a
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("drop put notify hint");

    wait_until(|| delivery.sent_count() == 2).await;

    let sent = delivery.sent_requests();
    let req_a = sent
        .iter()
        .find(|r| r.endpoint == target_a.endpoint)
        .expect("client A delivery");
    let req_b = sent
        .iter()
        .find(|r| r.endpoint == target_b.endpoint)
        .expect("client B delivery");

    // Verify RFC 8292 ES256 VAPID signature on both deliveries.
    let auth_hdr_a = req_a.vapid_authorization.as_deref().expect("vapid hdr a");
    verify_vapid_authorization_header(auth_hdr_a, &vapid_pk).expect("valid vapid sig a");
    let auth_hdr_b = req_b.vapid_authorization.as_deref().expect("vapid hdr b");
    verify_vapid_authorization_header(auth_hdr_b, &vapid_pk).expect("valid vapid sig b");

    // Client A decrypts RFC 8291 -> 512 B fixed bucket -> EncryptedHint -> XChaCha20-Poly1305 -> original hint!
    let plain_a = decrypt_webpush_aes128gcm(&ua_sk_a, &auth_a, &req_a.encrypted_body)
        .expect("decrypt rfc8291 a");
    assert_eq!(plain_a.len(), PUSH_BUCKET_HINT_SMALL_BYTES);
    let PushFrameV1::EncryptedHint {
        mailbox_id,
        nonce,
        ciphertext,
        ..
    } = PushFrameV1::unpack(&plain_a).expect("unpack a")
    else {
        panic!("expected EncryptedHint for preview-enabled client A");
    };
    assert_eq!(mailbox_id, *notify_keys.mailbox_id.as_bytes());
    let aad = BlindCipherEnvelopeV1::aead_aad(
        notify_keys.mailbox_id,
        notify_keys.write_vk,
        notify_keys.read_vk,
    );
    let recovered_hint = decrypt_stripped_notify_hint(
        notify_keys.mailbox_secret.expose_secret(),
        &aad,
        &nonce,
        &ciphertext,
    )
    .expect("decrypt hint a");
    assert_eq!(recovered_hint, hint);

    // Client B MUST strictly receive a 256 B Tickle (ZERO ciphertext leaked despite shared observer!).
    let plain_b = decrypt_webpush_aes128gcm(&ua_sk_b, &auth_b, &req_b.encrypted_body)
        .expect("decrypt rfc8291 b");
    assert_eq!(plain_b.len(), PUSH_BUCKET_TICKLE_BYTES);
    assert!(
        matches!(
            PushFrameV1::unpack(&plain_b),
            Ok(PushFrameV1::Tickle { .. })
        ),
        "NotifyOnly registration MUST NEVER receive encrypted hint ciphertext"
    );
}

#[tokio::test]
async fn remote_custodian_sharding_above_512_buckets_bypasses_host_dedicated_only() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_756_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x30; 32]),
        30,
        30,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        false,
    )
    .await;
    let custodian_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x31; 32]),
        31,
        31,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client1 = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x32; 32]),
        32,
        32,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let client2 = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x33; 32]),
        33,
        33,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // Agent's own host has `dedicated_only = true` with NO dedicated nodes; external observer
    // streams opened by the Push Agent MUST still bypass host `dedicated_only`!
    agent_node
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: Vec::new(),
            dedicated_only: true,
            auto_blind_file_max_mb: 0,
        });

    let delivery = Arc::new(MemoryPushDelivery::new());
    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    policy.max_mailboxes_per_client = 400;
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        policy,
        Arc::clone(&delivery) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent");

    // Client 1 watches buckets 0..300; Client 2 watches buckets 300..600 (total 600 > 512!).
    let mut last_keys: Option<BlindMailboxKeys> = None;
    let mut watches_1 = Vec::new();
    for i in 0u16..300 {
        let (_, w) = make_mailbox_and_watch(i);
        watches_1.push(PushMailboxWatchV1 {
            watch: w,
            delivery_mode: DropSubDeliveryMode::NotifyOnly,
        });
    }
    let mut watches_2 = Vec::new();
    for i in 300u16..600 {
        let (k, w) = make_mailbox_and_watch(i);
        if i == 599 {
            last_keys = Some(k);
        }
        watches_2.push(PushMailboxWatchV1 {
            watch: w,
            delivery_mode: DropSubDeliveryMode::NotifyOnly,
        });
    }

    let (_, _, target_1) = make_ua_target(41, "shard-client-1");
    let (_, _, target_2) = make_ua_target(42, "shard-client-2");
    let hints = vec![custodian_node.endpoint];

    let r1 = send_raw_rpc(&client1.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: [0x11; 16],
            revision: 1,
            target: target_1.clone(),
            preview_enabled: false,
            watches: watches_1.clone(),
            custodian_hints: hints.clone(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert!(matches!(r1, BlindPushRpcResp::Registered { .. }));

    let r2 = send_raw_rpc(&client2.fabric, agent_node.endpoint, |ch| {
        assert!(
            ch.required_pow_bits >= 2,
            "adaptive PoW must step up once unique watched mailboxes >= 256 (got {})",
            ch.required_pow_bits
        );
        let reg_id = [0x22; 16];
        let digest = push_register_op_digest(reg_id, 1, &target_2, false, &watches_2, &hints);
        let pow = solve_push_pow(
            agent_node.endpoint,
            client2.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 1,
            target: target_2.clone(),
            preview_enabled: false,
            watches: watches_2.clone(),
            custodian_hints: hints.clone(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert!(matches!(r2, BlindPushRpcResp::Registered { .. }));

    agent.reconcile_observers().await.expect("reconcile remote");
    assert_eq!(agent.active_unique_mailbox_count(), 600);
    assert_eq!(
        agent
            .remote_observer_shard_count(custodian_node.endpoint)
            .await,
        2,
        "600 watched mailboxes on one custodian must auto-shard into 2 observer streams"
    );

    // Deposit into bucket #599 (on shard 2) and confirm notification is delivered!
    let target_keys = last_keys.expect("keys 599");
    let _ = client2
        .fabric
        .drop_put_blind(
            custodian_node.endpoint,
            &target_keys,
            BlindPayloadV1::NotifyHint(b"shard2-ping".to_vec()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put to bucket 599");

    wait_until(|| delivery.sent_count() == 1).await;
    assert_eq!(delivery.sent_requests()[0].endpoint, target_2.endpoint);
}

#[tokio::test]
async fn cross_replica_k3_pin_id_dedup_and_3s_monotonic_coalescing() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(203, 1_757_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x40; 32]),
        40,
        40,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        false,
    )
    .await;
    let c1 = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x41; 32]),
        41,
        41,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let c2 = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x42; 32]),
        42,
        42,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let c3 = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x43; 32]),
        43,
        43,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x44; 32]),
        44,
        44,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let delivery = Arc::new(MemoryPushDelivery::new());
    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        policy,
        Arc::clone(&delivery) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent");

    let (keys, watch) = make_mailbox_and_watch(7);
    let (_, _, target) = make_ua_target(51, "dedup-coalesce");
    let watches = vec![PushMailboxWatchV1 {
        watch,
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];
    let hints = vec![c1.endpoint, c2.endpoint, c3.endpoint];

    let r = send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: [0x51; 16],
            revision: 1,
            target: target.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: hints.clone(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert!(matches!(r, BlindPushRpcResp::Registered { .. }));
    agent.reconcile_observers().await.expect("reconcile remote");

    // 1. k=3 cross-replica dedup: deposit the IDENTICAL sealed envelope (same pin_id) to C1, C2, C3.
    let pow = solve_first_write_pow(keys.mailbox_id, keys.write_vk, 12);
    let shared_env = BlindCipherEnvelopeV1::seal(
        &keys,
        &BlindPayloadV1::NotifyHint(b"dup-msg-1".to_vec()),
        pow,
    )
    .expect("seal");
    for custodian in [c1.endpoint, c2.endpoint, c3.endpoint] {
        put_raw_envelope_to_custodian(&client.local, custodian, shared_env.clone()).await;
    }

    wait_until(|| delivery.sent_count() == 1 && agent.stats().deduped_events == 2).await;
    assert_eq!(
        delivery.sent_count(),
        1,
        "k=3 identical pins MUST dedup to 1 push"
    );

    // 2. Burst coalescing within 3s monotonic window: send 4 distinct messages at +200ms intervals.
    for idx in 2u8..=5 {
        env.advance_ms(200);
        let msg = format!("burst-msg-{idx}");
        let _ = client
            .fabric
            .drop_put_blind(
                c1.endpoint,
                &keys,
                BlindPayloadV1::NotifyHint(msg.into_bytes()),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put burst");
    }
    wait_until(|| agent.stats().coalesced_events >= 4).await;
    // Still inside 3s window (only 800ms elapsed): MUST NOT have dispatched a second push yet!
    assert_eq!(delivery.sent_count(), 1);

    // Advance virtual monotonic clock past the 3000ms coalesce window -> exactly 1 coalesced flush!
    env.advance_ms(2_500);
    wait_until(|| delivery.sent_count() == 2).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        delivery.sent_count(),
        2,
        "4 burst messages within 3s must coalesce into 1 trailing push"
    );
}

#[tokio::test]
async fn owner_hijack_stale_revision_tombstone_pow_and_three_tier_quotas() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(204, 1_758_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x50; 32]),
        50,
        50,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let victim = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x51; 32]),
        51,
        51,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let attacker = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x52; 32]),
        52,
        52,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // Assign both victim and attacker to the same public `/24` subnet (1.1.1.0/24).
    hub.set_endpoint_ip(victim.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 10)));
    hub.set_endpoint_ip(attacker.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 20)));

    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 8;
    let quotas = PushAgentQuotas {
        max_regs_per_public_principal: 2,
        max_regs_per_subnet: 3,
        max_global_regs: 5,
        max_global_unique_mailboxes: 100,
        ..PushAgentQuotas::default()
    };
    let agent = BlindPushAgentComponent::start_with_quotas(
        Arc::clone(&agent_node.fabric),
        policy,
        quotas,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start agent");

    let (_, _, target_v) = make_ua_target(61, "victim");
    let (_, _, target_a) = make_ua_target(62, "attacker");
    let (_, watch) = make_mailbox_and_watch(9);
    let watches = vec![PushMailboxWatchV1 {
        watch,
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];
    let reg_id = [0x90; 16];

    // 1. Invalid PoW rejected.
    let bad_pow_resp = send_raw_rpc(&victim.fabric, agent_node.endpoint, |ch| {
        let digest = push_register_op_digest(reg_id, 1, &target_v, false, &watches, &[]);
        let valid = solve_push_pow(
            agent_node.endpoint,
            victim.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        // Find a guaranteed-invalid nonce.
        let mut bad = valid.wrapping_add(1);
        while blind_push::verify_push_pow(
            agent_node.endpoint,
            victim.endpoint,
            ch.nonce,
            1,
            digest,
            bad,
            ch.required_pow_bits,
        ) {
            bad = bad.wrapping_add(1);
        }
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 1,
            target: target_v.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: bad,
        }
    })
    .await;
    assert_eq!(
        bad_pow_resp,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::InvalidPow
        }
    );

    // 2. Valid PoW Register (rev 1) succeeds.
    let ok_resp = send_raw_rpc(&victim.fabric, agent_node.endpoint, |ch| {
        let digest = push_register_op_digest(reg_id, 1, &target_v, false, &watches, &[]);
        let pow = solve_push_pow(
            agent_node.endpoint,
            victim.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 1,
            target: target_v.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert!(matches!(ok_resp, BlindPushRpcResp::Registered { .. }));
    assert_eq!(agent.active_registration_count(), 1);

    // 3. Attacker using victim's exact `client_reg_id` cannot unregister victim (owner principal
    //    binding isolates `(Endpoint(attacker), reg_id)` from `(Endpoint(victim), reg_id)`).
    let attacker_unreg = send_raw_rpc(&attacker.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Unregister {
            client_reg_id: reg_id,
            revision: 2,
            credential: BlindAdmissionCredentialV1::Public,
        }
    })
    .await;
    assert_eq!(attacker_unreg, BlindPushRpcResp::Unregistered);
    assert_eq!(
        agent.active_registration_count(),
        1,
        "attacker Unregister MUST NOT delete victim's registration"
    );

    // 4. Stale revision rejected for victim (rev 1 <= 1).
    let stale_resp = send_raw_rpc(&victim.fabric, agent_node.endpoint, |ch| {
        let digest = push_register_op_digest(reg_id, 1, &target_v, false, &watches, &[]);
        let pow = solve_push_pow(
            agent_node.endpoint,
            victim.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 1,
            target: target_v.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert_eq!(
        stale_resp,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::StaleRevision
        }
    );

    // 5. Victim unregisters (rev 2), then stale Register (rev 2) is rejected by tombstone!
    let unreg_v = send_raw_rpc(&victim.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Unregister {
            client_reg_id: reg_id,
            revision: 2,
            credential: BlindAdmissionCredentialV1::Public,
        }
    })
    .await;
    assert_eq!(unreg_v, BlindPushRpcResp::Unregistered);
    assert_eq!(agent.active_registration_count(), 0);

    let replay_after_unreg = send_raw_rpc(&victim.fabric, agent_node.endpoint, |ch| {
        let digest = push_register_op_digest(reg_id, 2, &target_v, false, &watches, &[]);
        let pow = solve_push_pow(
            agent_node.endpoint,
            victim.endpoint,
            ch.nonce,
            2,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 2,
            target: target_v.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert_eq!(
        replay_after_unreg,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::StaleRevision
        }
    );

    // 6. 3-tier quotas: per-principal cap (2) + per-subnet `/24` cap (3).
    for (idx, rid) in [[1u8; 16], [2u8; 16]].into_iter().enumerate() {
        let r = send_raw_rpc(&victim.fabric, agent_node.endpoint, |ch| {
            let digest = push_register_op_digest(rid, 1, &target_v, false, &watches, &[]);
            let pow = solve_push_pow(
                agent_node.endpoint,
                victim.endpoint,
                ch.nonce,
                1,
                digest,
                ch.required_pow_bits,
            );
            BlindPushRpcReq::Register {
                client_reg_id: rid,
                revision: 1,
                target: target_v.clone(),
                preview_enabled: false,
                watches: watches.clone(),
                custodian_hints: Vec::new(),
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: pow,
            }
        })
        .await;
        assert!(
            matches!(r, BlindPushRpcResp::Registered { .. }),
            "reg {idx}"
        );
    }
    // 3rd reg by same principal hits Tier-1 principal cap (2).
    let tier1_over = send_raw_rpc(&victim.fabric, agent_node.endpoint, |ch| {
        let rid = [3u8; 16];
        let digest = push_register_op_digest(rid, 1, &target_v, false, &watches, &[]);
        let pow = solve_push_pow(
            agent_node.endpoint,
            victim.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: rid,
            revision: 1,
            target: target_v.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert_eq!(
        tier1_over,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::QuotaExceeded
        }
    );

    // Attacker on same `/24` subnet gets slot #3 (`subnet_count == 3`), then slot #4 hits Tier-2 subnet cap!
    let att_ok = send_raw_rpc(&attacker.fabric, agent_node.endpoint, |ch| {
        let rid = [4u8; 16];
        let digest = push_register_op_digest(rid, 1, &target_a, false, &watches, &[]);
        let pow = solve_push_pow(
            agent_node.endpoint,
            attacker.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: rid,
            revision: 1,
            target: target_a.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert!(matches!(att_ok, BlindPushRpcResp::Registered { .. }));

    let tier2_over = send_raw_rpc(&attacker.fabric, agent_node.endpoint, |ch| {
        let rid = [5u8; 16];
        let digest = push_register_op_digest(rid, 1, &target_a, false, &watches, &[]);
        let pow = solve_push_pow(
            agent_node.endpoint,
            attacker.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: rid,
            revision: 1,
            target: target_a.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: pow,
        }
    })
    .await;
    assert_eq!(
        tier2_over,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::QuotaExceeded
        }
    );
}

#[tokio::test]
async fn access_token_scope_isolation_live_revocation_and_lock_unlock_recovery() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(205, 1_759_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x60; 32]),
        60,
        60,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x61; 32]),
        61,
        61,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let delivery = Arc::new(MemoryPushDelivery::new());
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        PushAgentPolicy::private_default("mailto:ops@example.org"),
        Arc::clone(&delivery) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start private agent");
    let vapid_pk = agent.vapid_public_key().expect("vapid pk");

    let sub_only_issued = agent_node
        .fabric
        .create_scoped_blind_access_token(
            "sub-only".to_owned(),
            None,
            BlindAccessTokenScope::SubscribeOnly,
        )
        .await
        .expect("issue sub-only");
    let push_issued = agent_node
        .fabric
        .create_scoped_blind_access_token(
            "push-token".to_owned(),
            None,
            BlindAccessTokenScope::PushAgent,
        )
        .await
        .expect("issue push-agent");

    let sub_pair = sub_only_issued.token;
    let push_pair = push_issued.token;

    let (keys, watch) = make_mailbox_and_watch(12);
    let (_, _, target) = make_ua_target(71, "token-scoped");
    let watches = vec![PushMailboxWatchV1 {
        watch,
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];
    let hints = vec![agent_node.endpoint];

    // 1. SubscribeOnly token MUST be rejected with Unauthorized on blind-push/v1!
    let bad_scope_resp = send_raw_rpc(&client.fabric, agent_node.endpoint, |ch| {
        let digest = push_register_op_digest([0x70; 16], 1, &target, false, &watches, &hints);
        let (cred, _) = client.fabric.build_blind_admission_credential_for_target(
            agent_node.endpoint,
            ch.nonce,
            digest,
            Some(&sub_pair),
        );
        BlindPushRpcReq::Register {
            client_reg_id: [0x70; 16],
            revision: 1,
            target: target.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: hints.clone(),
            credential: cred,
            pow_nonce: 0,
        }
    })
    .await;
    assert_eq!(
        bad_scope_resp,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::Unauthorized
        }
    );

    // 2. PushAgent-scoped token succeeds.
    let ok_resp = send_raw_rpc(&client.fabric, agent_node.endpoint, |ch| {
        let digest = push_register_op_digest([0x71; 16], 1, &target, false, &watches, &hints);
        let (cred, _) = client.fabric.build_blind_admission_credential_for_target(
            agent_node.endpoint,
            ch.nonce,
            digest,
            Some(&push_pair),
        );
        BlindPushRpcReq::Register {
            client_reg_id: [0x71; 16],
            revision: 1,
            target: target.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: hints.clone(),
            credential: cred,
            pow_nonce: 0,
        }
    })
    .await;
    assert!(matches!(ok_resp, BlindPushRpcResp::Registered { .. }));
    assert_eq!(agent.active_registration_count(), 1);

    // 3. on_lock() synchronously zeroizes VAPID key, drops observers, and rejects RPCs.
    agent_node.fabric.lock().await.expect("lock agent node");
    assert!(agent.is_locked());
    assert_eq!(agent.vapid_public_key(), None);
    assert!(!agent.has_local_observer());
    assert_eq!(agent.active_registration_count(), 0);

    // Unlock restores VAPID key, persisted registration, and local observer!
    agent_node.fabric.unlock().await.expect("unlock agent node");
    agent.sync_after_unlock().await.expect("sync after unlock");
    assert!(!agent.is_locked());
    assert_eq!(agent.vapid_public_key(), Some(vapid_pk));
    assert!(agent.has_local_observer());
    assert_eq!(agent.active_registration_count(), 1);

    // Deposit push #1 -> delivered!
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &keys,
            BlindPayloadV1::NotifyHint(b"before-revoke".to_vec()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put before revoke");
    wait_until(|| delivery.sent_count() == 1).await;

    // 4. Live token revocation immediately evicts registration and halts future pushes!
    let revoked = agent_node
        .fabric
        .revoke_blind_access_token(push_issued.info.token_id)
        .await
        .expect("revoke token");
    assert!(revoked);
    assert_eq!(agent.active_registration_count(), 0);
    agent.sweep_revoked_registrations().await;

    env.advance_ms(5_000);
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &keys,
            BlindPayloadV1::NotifyHint(b"after-revoke".to_vec()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put after revoke");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        delivery.sent_count(),
        1,
        "revoked token MUST NOT receive any push deliveries"
    );
}

struct GatedGoneDelivery {
    sent: Mutex<Vec<PushDeliveryRequest>>,
    gate_first: Mutex<Option<tokio::sync::oneshot::Receiver<PushDeliveryOutcome>>>,
    first_started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    next_outcomes: Mutex<std::collections::VecDeque<PushDeliveryOutcome>>,
}

impl PushDeliveryPort for GatedGoneDelivery {
    fn deliver(&self, request: PushDeliveryRequest) -> PushDeliveryFuture<'_> {
        if let Ok(mut g) = self.sent.lock() {
            g.push(request);
        }
        let rx = self.gate_first.lock().ok().and_then(|mut g| g.take());
        let started = self.first_started.lock().ok().and_then(|mut g| g.take());
        if let Some(tx) = started {
            let _ = tx.send(());
        }
        Box::pin(async move {
            if let Some(rx) = rx {
                return rx.await.unwrap_or(PushDeliveryOutcome::Gone);
            }
            self.next_outcomes
                .lock()
                .ok()
                .and_then(|mut q| q.pop_front())
                .unwrap_or(PushDeliveryOutcome::Delivered)
        })
    }
}

#[tokio::test]
async fn delivery_outcomes_gone_target_revision_guard_413_tickle_retry_429_and_401() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(206, 1_760_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x70; 32]),
        70,
        70,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x71; 32]),
        71,
        71,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let gated = Arc::new(GatedGoneDelivery {
        sent: Mutex::new(Vec::new()),
        gate_first: Mutex::new(Some(release_rx)),
        first_started: Mutex::new(Some(started_tx)),
        next_outcomes: Mutex::new(
            vec![
                // For Part B (413 -> Tickle retry -> Delivered):
                PushDeliveryOutcome::PayloadTooLarge,
                PushDeliveryOutcome::Delivered,
                // For Part C (429 backoff -> 401 AuthRejected):
                PushDeliveryOutcome::RateLimited {
                    retry_after_ms: Some(15_000),
                },
                PushDeliveryOutcome::AuthRejected,
                // Finally a matching 410 Gone that SHOULD remove the registration:
                PushDeliveryOutcome::Gone,
            ]
            .into(),
        ),
    });

    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        policy,
        Arc::clone(&gated) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent");

    let domain = AccessDomainId::from_bytes([0x88; 32]);
    let phase = PhaseSecret::from_bytes([0x89; 32]);
    let user_id = UserId::from_bytes([0x8A; 32]);
    let notify_keys = derive_notify_blind_mailbox(domain, &phase, user_id);
    let (notify_watch, _) = peer_fabric::derive_domain_notify_watch(domain, &phase, user_id);
    let watches = vec![PushMailboxWatchV1 {
        watch: notify_watch,
        delivery_mode: DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES),
    }];
    let hints = vec![agent_node.endpoint];

    let (_, _, target_v1) = make_ua_target(81, "endpoint-v1");
    let (ua_sk_v2, auth_v2, target_v2) = make_ua_target(82, "endpoint-v2");
    let reg_id = [0x81; 16];

    let r1 = send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 1,
            target: target_v1.clone(),
            preview_enabled: true,
            watches: watches.clone(),
            custodian_hints: hints.clone(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert!(matches!(r1, BlindPushRpcResp::Registered { .. }));

    // Trigger Delivery 1 (target_revision = 1) which pauses inside GatedGoneDelivery.
    let hint1 = NotificationHintV1::new_clamped(
        [1; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Ops",
        None,
        "Alice",
        "First",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint1.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 1");
    started_rx.await.expect("delivery 1 started");

    // While Delivery 1 is in flight, client updates endpoint to `target_v2` (revision = 2, target_revision = 2).
    let r2 = send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: reg_id,
            revision: 2,
            target: target_v2.clone(),
            preview_enabled: true,
            watches: watches.clone(),
            custodian_hints: hints.clone(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert!(matches!(r2, BlindPushRpcResp::Registered { .. }));

    // Release Delivery 1 with `410 Gone` -> MUST be ignored because `target_revision` advanced!
    release_tx
        .send(PushDeliveryOutcome::Gone)
        .expect("release gone");
    wait_until(|| agent.stats().gone_stale_ignored_count == 1).await;
    assert_eq!(
        agent.active_registration_count(),
        1,
        "stale 410 Gone for superseded target_revision MUST NOT remove registration"
    );

    // Part B: 413 PayloadTooLarge triggers single automatic Tickle retry (`256 B`).
    env.advance_ms(4_000);
    let hint2 = NotificationHintV1::new_clamped(
        [2; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Ops",
        None,
        "Bob",
        "Large preview triggering 413 downgrade",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint2.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 2");
    wait_until(|| {
        agent.stats().payload_too_large_downgrades == 1 && agent.stats().delivered_count == 1
    })
    .await;
    let sent_after_413 = gated.sent.lock().expect("sent").clone();
    assert_eq!(sent_after_413.len(), 3);
    let retry_plain =
        decrypt_webpush_aes128gcm(&ua_sk_v2, &auth_v2, &sent_after_413[2].encrypted_body)
            .expect("decrypt 413 retry");
    assert_eq!(retry_plain.len(), PUSH_BUCKET_TICKLE_BYTES);
    assert!(matches!(
        PushFrameV1::unpack(&retry_plain),
        Ok(PushFrameV1::Tickle { .. })
    ));

    // Part C: 429 RateLimited backs off 15s; subsequent event waits until backoff expires and hits
    // 401 AuthRejected without removing the registration!
    env.advance_ms(4_000);
    let hint3 = NotificationHintV1::new_clamped(
        [3; 16],
        *domain.as_bytes(),
        HintKind::Mention,
        "Ops",
        None,
        "Carol",
        "Rate limit trigger",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint3.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 3");
    wait_until(|| agent.stats().rate_limited_count == 1).await;

    env.advance_ms(5_000);
    let hint4 = NotificationHintV1::new_clamped(
        [4; 16],
        *domain.as_bytes(),
        HintKind::Mention,
        "Ops",
        None,
        "Dave",
        "Held during 429 backoff",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint4.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 4");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        agent.stats().vapid_auth_rejected_count,
        0,
        "event arriving during 429 backoff must wait"
    );

    env.advance_ms(12_000);
    wait_until(|| agent.stats().vapid_auth_rejected_count == 1).await;
    assert_eq!(
        agent.active_registration_count(),
        1,
        "401 AuthRejected must alert without deleting registration"
    );

    // Finally, a matching-target_revision 410 Gone removes the registration cleanly.
    env.advance_ms(5_000);
    let hint5 = NotificationHintV1::new_clamped(
        [5; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Ops",
        None,
        "Eve",
        "Final gone",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint5.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 5");
    wait_until(|| agent.stats().gone_removed_count == 1).await;
    assert_eq!(agent.active_registration_count(), 0);
}

#[tokio::test]
async fn push_client_dedicated_only_custom_precedence_personal_exclusion_mute_and_vapid_mismatch() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(207, 1_761_000_000_000));
    let public_agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x80; 32]),
        80,
        80,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x81; 32]),
        81,
        81,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let mut pub_policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    pub_policy.public_base_pow_bits = 4;
    let public_agent = BlindPushAgentComponent::start(
        Arc::clone(&public_agent_node.fabric),
        pub_policy,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start public agent");
    let pub_vapid = public_agent.vapid_public_key().expect("pub vapid");

    // Create 3 domains on client: Personal Space, Group Space A (active), Group Space B (muted).
    let local_user = client_node.device.user_id();
    let personal_space = SpaceId::personal(local_user);
    let personal_domain = client_node
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: personal_space.default_domain(),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create personal domain");
    let group_a = client_node
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0xA1; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create group A");
    let group_b = client_node
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0xB2; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create group B");

    let public_record = PublicPushAgentRecord::new(
        public_agent_node.endpoint,
        Vec::new(),
        pub_vapid,
        Some("Public Directory Agent".to_owned()),
    )
    .expect("public record");
    let (_, _, target) = make_ua_target(91, "client-component");

    // 1. `blind_dedicated_only == true` with no `custom_agent` MUST fail closed and NEVER contact
    //    `public_directory_agents`!
    client_node
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: Vec::new(),
            dedicated_only: true,
            auto_blind_file_max_mb: 0,
        });
    let client_comp = PushClientComponent::new(
        Arc::clone(&client_node.fabric),
        PushClientConfig {
            enabled: true,
            preview_enabled: true,
            allow_personal_on_third_party: false,
            muted_domains: BTreeSet::from([group_b]),
            custom_agent: None,
            public_directory_agents: vec![public_record.clone()],
            delivery_target: Some(target.clone()),
            max_mailboxes: None,
        },
    );
    assert_eq!(
        client_comp.sync_registration().await,
        Err(PushClientError::DedicatedOnlyBlocked)
    );
    assert_eq!(
        client_comp.status(),
        PushClientStatus::BlockedByDedicatedOnly
    );
    assert_eq!(public_agent.active_registration_count(), 0);

    // 2. When `custom_agent` is configured and unreachable, MUST fail and NEVER silently fall back
    //    to `public_directory_agents` even when `dedicated_only == false`!
    client_node
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy::default());
    let unreachable_custom = PrivatePushAgentInvite {
        agent: PublicPushAgentRecord::new(
            EndpointId::from_bytes([0xFE; 32]),
            Vec::new(),
            pub_vapid,
            Some("Offline Custom".to_owned()),
        )
        .expect("custom record"),
        token: None,
    };
    let mut cfg = client_comp.config();
    cfg.custom_agent = Some(unreachable_custom);
    client_comp.set_config(cfg);
    assert!(client_comp.sync_registration().await.is_err());
    assert_eq!(
        public_agent.active_registration_count(),
        0,
        "custom Push Agent failure MUST NOT silently fall back to public directory"
    );

    // 3. Watch filtering excludes `personal_domain` (for third-party agent) AND `group_b` (muted),
    //    keeping ONLY `group_a`!
    let mut cfg = client_comp.config();
    cfg.custom_agent = None;
    client_comp.set_config(cfg.clone());
    let collected = client_comp
        .collect_watches(&cfg, true, 64)
        .expect("collect watches");
    assert_eq!(collected.excluded_personal_count, 1);
    assert_eq!(collected.excluded_muted_count, 1);
    assert_eq!(collected.included_domains, vec![group_a]);
    assert!(!collected.included_domains.contains(&personal_domain));
    assert!(!collected.included_domains.contains(&group_b));

    // Register against public directory agent succeeds and updates status + persists revision.
    let status = client_comp
        .sync_registration()
        .await
        .expect("register with public agent");
    assert!(matches!(
        status,
        PushClientStatus::Registered {
            agent_endpoint,
            vapid_public_key,
            ..
        } if agent_endpoint == public_agent_node.endpoint && vapid_public_key == pub_vapid
    ));
    assert_eq!(public_agent.active_registration_count(), 1);

    // Unregister cleanly removes registration and advances revision.
    let unreg_status = client_comp.unregister().await.expect("unregister");
    assert!(matches!(
        unreg_status,
        PushClientStatus::Unregistered { .. }
    ));
    assert_eq!(public_agent.active_registration_count(), 0);

    // 4. VAPID public key mismatch MUST fail closed with `VapidKeyMismatch`!
    let wrong_vapid = *blind_push::VapidKeyPair::from_sealed_seed(&[0xEE; 32])
        .expect("wrong vapid")
        .public_key_bytes();
    assert_ne!(wrong_vapid, pub_vapid);
    let mismatched_record = PublicPushAgentRecord::new(
        public_agent_node.endpoint,
        Vec::new(),
        wrong_vapid,
        Some("Tampered Key".to_owned()),
    )
    .expect("mismatched record");
    let mut cfg_mismatch = client_comp.config();
    cfg_mismatch.public_directory_agents = vec![mismatched_record];
    client_comp.set_config(cfg_mismatch);
    assert_eq!(
        client_comp.sync_registration().await,
        Err(PushClientError::VapidKeyMismatch)
    );
    assert_eq!(
        client_comp.status(),
        PushClientStatus::VapidMismatch {
            agent_endpoint: public_agent_node.endpoint
        }
    );
}

#[test]
fn unregister_digest_binds_client_reg_id_and_revision() {
    let d1 = push_unregister_op_digest([1; 16], 1);
    let d2 = push_unregister_op_digest([1; 16], 2);
    let d3 = push_unregister_op_digest([2; 16], 1);
    assert_ne!(d1, d2);
    assert_ne!(d1, d3);
}

#[tokio::test]
async fn unregister_unknown_zero_kv_writes_and_tombstone_isolation_caps() {
    let hub = InMemoryNetHub::new();
    let t0 = 1_762_000_000_000u64;
    let env = Arc::new(DeterministicEnv::new(301, t0));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x90; 32]),
        90,
        90,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let victim = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x91; 32]),
        91,
        91,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let attacker_a = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x92; 32]),
        92,
        92,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let attacker_b = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x93; 32]),
        93,
        93,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    hub.set_endpoint_ip(victim.endpoint, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 10)));
    hub.set_endpoint_ip(attacker_a.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 10)));
    hub.set_endpoint_ip(attacker_b.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 20)));

    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    let quotas = PushAgentQuotas {
        max_tombstones_per_principal: 2,
        max_tombstones_per_subnet: 3,
        max_global_tombstones: 5,
        ..PushAgentQuotas::default()
    };
    let agent = BlindPushAgentComponent::start_with_quotas(
        Arc::clone(&agent_node.fabric),
        policy,
        quotas,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start agent");

    // 1. Zero-PoW Unregister spam for 50 fabricated client_reg_ids MUST write ZERO tombstones.
    for i in 0u8..50 {
        let resp = send_raw_rpc(&attacker_a.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Unregister {
                client_reg_id: [i; 16],
                revision: 1,
                credential: BlindAdmissionCredentialV1::Public,
            }
        })
        .await;
        assert_eq!(resp, BlindPushRpcResp::Unregistered);
    }
    assert_eq!(agent.tombstone_count(), 0);
    let stored_tombs = load_active_push_tombstones(&agent_node.local, env.wall_clock_ms())
        .await
        .expect("load tombstones");
    assert!(
        stored_tombs.is_empty(),
        "unknown Unregister RPCs MUST NOT allocate or persist tombstones"
    );

    // 2. Victim registers + unregisters `victim_reg` (rev 2 tombstone).
    let (_, _, target_v) = make_ua_target(91, "victim-tomb");
    let (_, _, target_a) = make_ua_target(92, "attacker-tomb");
    let (_, watch) = make_mailbox_and_watch(101);
    let watches = vec![PushMailboxWatchV1 {
        watch,
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];
    let victim_reg = [0xAA; 16];
    assert!(matches!(
        send_raw_rpc(&victim.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: victim_reg,
                revision: 1,
                target: target_v.clone(),
                preview_enabled: false,
                watches: watches.clone(),
                custodian_hints: Vec::new(),
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    assert_eq!(
        send_raw_rpc(&victim.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Unregister {
                client_reg_id: victim_reg,
                revision: 2,
                credential: BlindAdmissionCredentialV1::Public,
            }
        })
        .await,
        BlindPushRpcResp::Unregistered
    );
    assert_eq!(agent.tombstone_count(), 1);

    // 3. Attacker A registers + unregisters 5 distinct reg_ids -> capped at 2 tombstones (only
    //    evicting Attacker A's own oldest tombstones); Attacker B on the SAME `/24` subnet
    //    registers + unregisters 4 distinct reg_ids -> subnet cap (3) evicts ONLY 1.1.1.0/24
    //    tombstones, NEVER Victim's tombstone!
    for idx in 1u8..=5 {
        env.advance_ms(1_000);
        let rid = [0xB0 + idx; 16];
        assert!(matches!(
            send_raw_rpc(&attacker_a.fabric, agent_node.endpoint, |_| {
                BlindPushRpcReq::Register {
                    client_reg_id: rid,
                    revision: 1,
                    target: target_a.clone(),
                    preview_enabled: false,
                    watches: watches.clone(),
                    custodian_hints: Vec::new(),
                    credential: BlindAdmissionCredentialV1::Public,
                    pow_nonce: 0,
                }
            })
            .await,
            BlindPushRpcResp::Registered { .. }
        ));
        assert_eq!(
            send_raw_rpc(&attacker_a.fabric, agent_node.endpoint, |_| {
                BlindPushRpcReq::Unregister {
                    client_reg_id: rid,
                    revision: 2,
                    credential: BlindAdmissionCredentialV1::Public,
                }
            })
            .await,
            BlindPushRpcResp::Unregistered
        );
    }
    assert_eq!(
        agent.tombstone_count(),
        3,
        "1 victim + 2 attacker_a tombstones (per-principal cap = 2)"
    );

    for idx in 1u8..=4 {
        env.advance_ms(1_000);
        let rid = [0xC0 + idx; 16];
        assert!(matches!(
            send_raw_rpc(&attacker_b.fabric, agent_node.endpoint, |_| {
                BlindPushRpcReq::Register {
                    client_reg_id: rid,
                    revision: 1,
                    target: target_a.clone(),
                    preview_enabled: false,
                    watches: watches.clone(),
                    custodian_hints: Vec::new(),
                    credential: BlindAdmissionCredentialV1::Public,
                    pow_nonce: 0,
                }
            })
            .await,
            BlindPushRpcResp::Registered { .. }
        ));
        assert_eq!(
            send_raw_rpc(&attacker_b.fabric, agent_node.endpoint, |_| {
                BlindPushRpcReq::Unregister {
                    client_reg_id: rid,
                    revision: 2,
                    credential: BlindAdmissionCredentialV1::Public,
                }
            })
            .await,
            BlindPushRpcResp::Unregistered
        );
    }
    assert_eq!(
        agent.tombstone_count(),
        4,
        "1 victim + 3 attacker-subnet tombstones (per-subnet cap = 3)"
    );

    // Victim's tombstone MUST still reject stale rev 2 replay!
    let victim_replay = send_raw_rpc(&victim.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: victim_reg,
            revision: 2,
            target: target_v.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: Vec::new(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert_eq!(
        victim_replay,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::StaleRevision
        },
        "attacker tombstone churn MUST NEVER evict another principal's tombstone"
    );
}

#[tokio::test]
async fn mutation_serialization_policy_tightening_eviction_initial_locked_and_unlock_hydration() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(302, 1_763_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x94; 32]),
        94,
        94,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client_a = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x95; 32]),
        95,
        95,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let client_b = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x96; 32]),
        96,
        96,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // 1. Starting on an ALREADY-LOCKED node initializes `is_locked() == true` and fails closed.
    agent_node.fabric.lock().await.expect("lock before start");
    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    let quotas = PushAgentQuotas {
        max_regs_per_public_principal: 2,
        max_global_regs: 2,
        ..PushAgentQuotas::default()
    };
    let agent = BlindPushAgentComponent::start_with_quotas(
        Arc::clone(&agent_node.fabric),
        policy.clone(),
        quotas,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start while locked");
    assert!(agent.is_locked());
    assert_eq!(agent.vapid_public_key(), None);
    let ch = blind_push_service_channel_name().expect("channel");
    if let Ok((conn, stream)) = client_a
        .fabric
        .open_service_stream(agent_node.endpoint, &ch)
        .await
    {
        if let Ok(Some(frame)) = stream.recv_frame_bounded(64 * 1024).await {
            assert_eq!(
                BlindPushRpcResp::from_canonical_bytes(&frame),
                Ok(BlindPushRpcResp::Rejected {
                    reason: PushRejectReason::Disabled
                })
            );
        }
        stream.close().await;
        conn.close().await;
    }

    // Unlock restores normal operation.
    agent_node.fabric.unlock().await.expect("unlock");
    agent.sync_after_unlock().await.expect("sync after unlock");
    assert!(!agent.is_locked());
    assert!(agent.vapid_public_key().is_some());

    // 2. Concurrent `Register` flood (8 simultaneous RPCs) cannot bypass `max_regs_per_public_principal = 2`.
    let (_, _, target_fcm) = make_ua_target(95, "conc-fcm");
    let (_, watch) = make_mailbox_and_watch(102);
    let watches = vec![PushMailboxWatchV1 {
        watch: watch.clone(),
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];
    let mut join_set = tokio::task::JoinSet::new();
    for idx in 1u8..=8 {
        let fabric = Arc::clone(&client_a.fabric);
        let agent_ep = agent_node.endpoint;
        let t = target_fcm.clone();
        let w = watches.clone();
        join_set.spawn(async move {
            send_raw_rpc(&fabric, agent_ep, |_| BlindPushRpcReq::Register {
                client_reg_id: [idx; 16],
                revision: 1,
                target: t,
                preview_enabled: false,
                watches: w,
                custodian_hints: Vec::new(),
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            })
            .await
        });
    }
    let mut ok_count = 0usize;
    let mut quota_count = 0usize;
    while let Some(res) = join_set.join_next().await {
        match res.expect("join rpc") {
            BlindPushRpcResp::Registered { .. } => ok_count += 1,
            BlindPushRpcResp::Rejected {
                reason: PushRejectReason::QuotaExceeded,
            } => quota_count += 1,
            other => panic!("unexpected concurrent register resp: {other:?}"),
        }
    }
    assert_eq!(ok_count, 2, "serialized mutation_gate must admit exactly 2");
    assert_eq!(quota_count, 6, "remaining 6 must hit QuotaExceeded");
    assert_eq!(agent.active_registration_count(), 2);
    assert_eq!(
        load_active_push_registrations(&agent_node.local, env.wall_clock_ms())
            .await
            .expect("load active")
            .len(),
        2
    );

    // Reset to 1 public FCM registration + 1 AccessToken Apple registration.
    agent.set_policy(PushAgentPolicy::off()).await.expect("off");
    let push_token = agent_node
        .fabric
        .create_scoped_blind_access_token(
            "tighten-token".to_owned(),
            None,
            BlindAccessTokenScope::PushAgent,
        )
        .await
        .expect("issue token")
        .token;
    agent.set_policy(policy.clone()).await.expect("public");
    // Unregister the 2 previous regs first so quota slots are clean.
    let existing = load_active_push_registrations(&agent_node.local, env.wall_clock_ms())
        .await
        .expect("load");
    for reg in existing {
        let _ = send_raw_rpc(&client_a.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Unregister {
                client_reg_id: reg.client_reg_id,
                revision: reg.revision + 1,
                credential: BlindAdmissionCredentialV1::Public,
            }
        })
        .await;
    }
    assert_eq!(agent.active_registration_count(), 0);

    let sk_apple = derive_p256_secret_from_seed(&[0x96; 32], b"ua-apple").expect("sk");
    let target_apple = PushDeliveryTargetV1 {
        endpoint: "https://web.push.apple.com/Qapple-target".to_owned(),
        p256dh: p256_public_key_uncompressed(&sk_apple.public_key()).expect("pk"),
        auth: [0x66; 16],
        use_vapid: true,
    };
    assert!(matches!(
        send_raw_rpc(&client_a.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0xA1; 16],
                revision: 1,
                target: target_fcm.clone(),
                preview_enabled: false,
                watches: watches.clone(),
                custodian_hints: Vec::new(),
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    assert!(matches!(
        send_raw_rpc(&client_b.fabric, agent_node.endpoint, |ch| {
            let rid = [0xB1; 16];
            let digest = push_register_op_digest(rid, 1, &target_apple, false, &watches, &[]);
            let (cred, _) = client_b.fabric.build_blind_admission_credential_for_target(
                agent_node.endpoint,
                ch.nonce,
                digest,
                Some(&push_token),
            );
            BlindPushRpcReq::Register {
                client_reg_id: rid,
                revision: 1,
                target: target_apple.clone(),
                preview_enabled: false,
                watches: watches.clone(),
                custodian_hints: Vec::new(),
                credential: cred,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    assert_eq!(agent.active_registration_count(), 2);

    // 3a. Narrowing `allowed_rules` to FCM-only evicts the Apple registration from memory AND ServiceKv!
    let mut fcm_only = policy.clone();
    fcm_only.allowed_rules = vec![
        PushTargetRule::new("fcm.googleapis.com", Some("/fcm/send"), Some(443)).expect("rule"),
    ];
    agent.set_policy(fcm_only).await.expect("narrow rules");
    assert_eq!(agent.active_registration_count(), 1);
    assert_eq!(
        load_active_push_registrations(&agent_node.local, env.wall_clock_ms())
            .await
            .expect("load after rule narrow")
            .len(),
        1
    );

    // 3b. Tightening mode `Public -> Private` evicts the remaining Public registration from memory AND ServiceKv!
    let mut priv_policy = PushAgentPolicy::private_default("mailto:ops@example.org");
    priv_policy.allowed_rules = vec![
        PushTargetRule::new("fcm.googleapis.com", Some("/fcm/send"), Some(443)).expect("rule"),
    ];
    agent
        .set_policy(priv_policy)
        .await
        .expect("tighten to private");
    assert_eq!(agent.active_registration_count(), 0);
    assert!(
        load_active_push_registrations(&agent_node.local, env.wall_clock_ms())
            .await
            .expect("load after private")
            .is_empty()
    );

    // 4. Unlock hydration serialization: concurrent `on_unlock()` + `sync_after_unlock()` + new
    //    registration never overwrites newly accepted registrations.
    agent.set_policy(policy).await.expect("back to public");
    assert!(matches!(
        send_raw_rpc(&client_a.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0xD1; 16],
                revision: 1,
                target: target_fcm.clone(),
                preview_enabled: false,
                watches: watches.clone(),
                custodian_hints: Vec::new(),
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    agent_node.fabric.lock().await.expect("lock");
    agent_node.fabric.unlock().await.expect("unlock");
    agent.sync_after_unlock().await.expect("sync after unlock");
    assert!(matches!(
        send_raw_rpc(&client_a.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0xD2; 16],
                revision: 1,
                target: target_fcm.clone(),
                preview_enabled: false,
                watches: watches.clone(),
                custodian_hints: Vec::new(),
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    // Re-calling `sync_after_unlock` after accepting `[0xD2; 16]` MUST NOT clobber it!
    agent
        .sync_after_unlock()
        .await
        .expect("idempotent sync_after_unlock");
    assert_eq!(agent.active_registration_count(), 2);
}

#[tokio::test]
async fn remote_observer_decoupled_rpc_backoff_cap_partial_shard_recovery_and_auto_reconnect() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(303, 1_764_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA0; 32]),
        100,
        100,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        false,
    )
    .await;
    let client1 = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA1; 32]),
        101,
        101,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let client2 = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA2; 32]),
        102,
        102,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    policy.max_mailboxes_per_client = 400;
    let quotas = PushAgentQuotas {
        max_remote_observers: 2,
        ..PushAgentQuotas::default()
    };
    let agent = BlindPushAgentComponent::start_with_quotas(
        Arc::clone(&agent_node.fabric),
        policy,
        quotas,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start agent");

    // 1. Public caller passes 6 bogus offline custodian hints -> Register succeeds immediately
    //    (decoupled from remote dials), public hint cap + max_remote_observers (2) limit dials,
    //    and exponential backoff suppresses redials until >= 1000ms elapses!
    let offline_hints: Vec<EndpointId> = (0xE1u8..=0xE6u8)
        .map(|b| EndpointId::from_bytes([b; 32]))
        .collect();
    let (_, w_small) = make_mailbox_and_watch(1);
    let (_, _, target_off) = make_ua_target(101, "offline-hints");
    let r_off = send_raw_rpc(&client1.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: [0xE0; 16],
            revision: 1,
            target: target_off.clone(),
            preview_enabled: false,
            watches: vec![PushMailboxWatchV1 {
                watch: w_small,
                delivery_mode: DropSubDeliveryMode::NotifyOnly,
            }],
            custodian_hints: offline_hints.clone(),
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert!(matches!(r_off, BlindPushRpcResp::Registered { .. }));

    agent
        .reconcile_observers()
        .await
        .expect("reconcile offline hints");
    let dialed_first: Vec<u64> = offline_hints
        .iter()
        .map(|ep| hub.streams_opened_count(agent_node.endpoint, *ep))
        .collect();
    let total_dialed_first: u64 = dialed_first.iter().sum();
    assert!(
        total_dialed_first <= 2,
        "max_remote_observers=2 must bound distinct dialed offline hints (got {dialed_first:?})"
    );
    // Immediate reconcile inside 1s backoff window MUST NOT redial!
    env.advance_ms(500);
    agent
        .reconcile_observers()
        .await
        .expect("reconcile within backoff");
    let total_dialed_during_backoff: u64 = offline_hints
        .iter()
        .map(|ep| hub.streams_opened_count(agent_node.endpoint, *ep))
        .sum();
    assert_eq!(
        total_dialed_during_backoff, total_dialed_first,
        "exponential dial backoff MUST skip redialing before retry_after_mono_ms"
    );

    // Unregister the offline test registration cleanly.
    assert_eq!(
        send_raw_rpc(&client1.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Unregister {
                client_reg_id: [0xE0; 16],
                revision: 2,
                credential: BlindAdmissionCredentialV1::Public,
            }
        })
        .await,
        BlindPushRpcResp::Unregistered
    );

    // 2. Partial-shard death detection & automatic recovery on a 2-shard (> 512 bucket) remote
    //    observer using a deterministic mock custodian that kills ONLY shard #2 while shard #1
    //    remains open!
    let mock_custodian_ep = EndpointId::from_bytes([0xD5; 32]);
    let mock_net = hub.register_endpoint(mock_custodian_ep);
    let (kill_shard2_tx, kill_shard2_rx) = tokio::sync::oneshot::channel::<()>();
    let kill_shard2_rx = Arc::new(tokio::sync::Mutex::new(Some(kill_shard2_rx)));
    let (kill_all_tx, _kill_all_rx) = tokio::sync::broadcast::channel::<()>(4);
    let kill_all_tx_srv = kill_all_tx.clone();
    let mock_streams_seen = Arc::new(AtomicUsize::new(0));
    let mock_streams_srv = Arc::clone(&mock_streams_seen);

    let mock_task = tokio::spawn(async move {
        loop {
            let Some(conn) = mock_net.accept_connection().await else {
                break;
            };
            let kill_shard2_conn = Arc::clone(&kill_shard2_rx);
            let kill_all_conn = kill_all_tx_srv.clone();
            let streams_conn = Arc::clone(&mock_streams_srv);
            tokio::spawn(async move {
                while let Some(stream) = conn.accept_bi().await {
                    let idx = streams_conn.fetch_add(1, Ordering::SeqCst) + 1;
                    let kill_s2 = Arc::clone(&kill_shard2_conn);
                    let mut kill_all = kill_all_conn.subscribe();
                    tokio::spawn(async move {
                        let Ok(Some(preamble_raw)) = stream.recv_frame_bounded(16 * 1024).await
                        else {
                            return;
                        };
                        if !matches!(
                            ConnectionPreambleV1::from_canonical_bytes(&preamble_raw),
                            Ok(ConnectionPreambleV1::BlindDrop(
                                BlindDropStreamKind::Subscribe
                            ))
                        ) {
                            return;
                        }
                        let challenge = BlindDropSubChallenge { nonce: [0x55; 32] };
                        if stream
                            .send_frame(Bytes::from(challenge.to_canonical_bytes()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let Ok(Some(_sub_req)) = stream.recv_frame_bounded(512 * 1024).await else {
                            return;
                        };
                        let hello = DropStreamFrame::Hello {
                            custodian_boot_epoch: NonZeroU64::new(1).expect("nz"),
                            watermarks: Vec::new(),
                        };
                        if stream
                            .send_frame(Bytes::from(hello.to_canonical_bytes()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if idx == 2 {
                            // Shard #2 dies on signal while shard #1 stays alive!
                            let rx = kill_s2.lock().await.take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                            stream.close().await;
                            return;
                        }
                        // All other shards stay alive until `kill_all` is broadcast.
                        let _ = kill_all.recv().await;
                        stream.close().await;
                    });
                }
            });
        }
    });

    // Register 600 buckets across client1 + client2 targeting `mock_custodian_ep` -> 2 shards.
    let mut w1 = Vec::new();
    for i in 0u16..300 {
        let (_, w) = make_mailbox_and_watch(i);
        w1.push(PushMailboxWatchV1 {
            watch: w,
            delivery_mode: DropSubDeliveryMode::NotifyOnly,
        });
    }
    let mut w2 = Vec::new();
    for i in 300u16..600 {
        let (_, w) = make_mailbox_and_watch(i);
        w2.push(PushMailboxWatchV1 {
            watch: w,
            delivery_mode: DropSubDeliveryMode::NotifyOnly,
        });
    }
    let (_, _, t1) = make_ua_target(111, "ps-c1");
    let (_, _, t2) = make_ua_target(112, "ps-c2");
    assert!(matches!(
        send_raw_rpc(&client1.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0xF1; 16],
                revision: 1,
                target: t1.clone(),
                preview_enabled: false,
                watches: w1.clone(),
                custodian_hints: vec![mock_custodian_ep],
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    assert!(matches!(
        send_raw_rpc(&client2.fabric, agent_node.endpoint, |ch| {
            let rid = [0xF2; 16];
            let hints = vec![mock_custodian_ep];
            let digest = push_register_op_digest(rid, 1, &t2, false, &w2, &hints);
            let pow = solve_push_pow(
                agent_node.endpoint,
                client2.endpoint,
                ch.nonce,
                1,
                digest,
                ch.required_pow_bits,
            );
            BlindPushRpcReq::Register {
                client_reg_id: rid,
                revision: 1,
                target: t2.clone(),
                preview_enabled: false,
                watches: w2.clone(),
                custodian_hints: hints,
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: pow,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    agent
        .reconcile_observers()
        .await
        .expect("reconcile 2-shard observer");
    assert_eq!(
        agent.remote_observer_shard_count(mock_custodian_ep).await,
        2
    );

    // Kill ONLY shard #2 -> shard_count drops from 2 to 1 while shard #1 stays alive!
    kill_shard2_tx.send(()).expect("kill shard 2");
    for _ in 0..100 {
        if agent.remote_observer_shard_count(mock_custodian_ep).await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        agent.remote_observer_shard_count(mock_custodian_ep).await,
        1,
        "shard 2 must be dead while shard 1 remains alive"
    );

    // Advance virtual clock past health check interval -> periodic maintenance detects
    // `live_shards (1) < expected_shards (2)` and automatically recovers back to 2 live shards!
    env.advance_ms(OBSERVER_HEALTH_CHECK_INTERVAL_MS + 1_000);
    for _ in 0..200 {
        if agent.remote_observer_shard_count(mock_custodian_ep).await == 2
            && mock_streams_seen.load(Ordering::SeqCst) >= 4
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        agent.remote_observer_shard_count(mock_custodian_ep).await,
        2,
        "partial-shard death MUST be detected and recovered to 2 full shards"
    );
    assert!(mock_streams_seen.load(Ordering::SeqCst) >= 4);

    // 3. Silent full observer exit -> debounced auto-reconnect restores observer automatically!
    let streams_before_drop = mock_streams_seen.load(Ordering::SeqCst);
    let _ = kill_all_tx.send(());
    for _ in 0..100 {
        if agent.remote_observer_shard_count(mock_custodian_ep).await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Advance past 1s reconnect debounce.
    env.advance_ms(1_500);
    for _ in 0..200 {
        if agent.remote_observer_shard_count(mock_custodian_ep).await == 2
            && agent.stats().observer_reconnects >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        agent.stats().observer_reconnects >= 1,
        "silent observer exit MUST trigger debounced auto-reconnect"
    );
    assert_eq!(
        agent.remote_observer_shard_count(mock_custodian_ep).await,
        2
    );
    assert!(mock_streams_seen.load(Ordering::SeqCst) >= streams_before_drop + 2);

    mock_task.abort();
}

struct PerTargetBlockingDelivery {
    slow_endpoint: String,
    slow_started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    slow_release: Mutex<Option<tokio::sync::oneshot::Receiver<PushDeliveryOutcome>>>,
    delivered_endpoints: Mutex<Vec<String>>,
}

impl PushDeliveryPort for PerTargetBlockingDelivery {
    fn deliver(&self, request: PushDeliveryRequest) -> PushDeliveryFuture<'_> {
        let ep = request.endpoint.clone();
        let is_slow = ep == self.slow_endpoint;
        let rx = if is_slow {
            if let Some(tx) = self.slow_started.lock().ok().and_then(|mut g| g.take()) {
                let _ = tx.send(());
            }
            self.slow_release.lock().ok().and_then(|mut g| g.take())
        } else {
            None
        };
        Box::pin(async move {
            let outcome = if let Some(rx) = rx {
                rx.await.unwrap_or(PushDeliveryOutcome::Delivered)
            } else {
                PushDeliveryOutcome::Delivered
            };
            if let Ok(mut g) = self.delivered_endpoints.lock() {
                g.push(ep);
            }
            outcome
        })
    }
}

#[tokio::test]
async fn slow_delivery_target_does_not_head_of_line_block_other_clients() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(304, 1_765_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA4; 32]),
        104,
        104,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client_a = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA5; 32]),
        105,
        105,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let client_b = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA6; 32]),
        106,
        106,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let (_, _, target_a) = make_ua_target(105, "slow-client-a");
    let (_, _, target_b) = make_ua_target(106, "fast-client-b");

    let (slow_started_tx, slow_started_rx) = tokio::sync::oneshot::channel();
    let (slow_release_tx, slow_release_rx) = tokio::sync::oneshot::channel();
    let delivery = Arc::new(PerTargetBlockingDelivery {
        slow_endpoint: target_a.endpoint.clone(),
        slow_started: Mutex::new(Some(slow_started_tx)),
        slow_release: Mutex::new(Some(slow_release_rx)),
        delivered_endpoints: Mutex::new(Vec::new()),
    });

    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        policy,
        Arc::clone(&delivery) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent");

    let (keys_a, watch_a) = make_mailbox_and_watch(201);
    let (keys_b, watch_b) = make_mailbox_and_watch(202);
    assert!(matches!(
        send_raw_rpc(&client_a.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0x1A; 16],
                revision: 1,
                target: target_a.clone(),
                preview_enabled: false,
                watches: vec![PushMailboxWatchV1 {
                    watch: watch_a,
                    delivery_mode: DropSubDeliveryMode::NotifyOnly,
                }],
                custodian_hints: vec![agent_node.endpoint],
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    assert!(matches!(
        send_raw_rpc(&client_b.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0x2B; 16],
                revision: 1,
                target: target_b.clone(),
                preview_enabled: false,
                watches: vec![PushMailboxWatchV1 {
                    watch: watch_b,
                    delivery_mode: DropSubDeliveryMode::NotifyOnly,
                }],
                custodian_hints: vec![agent_node.endpoint],
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));

    // Trigger Client A (blocks inside delivery port!).
    let _ = client_a
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &keys_a,
            BlindPayloadV1::NotifyHint(b"slow-msg".to_vec()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put a");
    slow_started_rx.await.expect("client A delivery started");

    // While Client A is STILL blocked, trigger Client B -> MUST complete immediately!
    let _ = client_b
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &keys_b,
            BlindPayloadV1::NotifyHint(b"fast-msg".to_vec()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put b");
    wait_until(|| agent.stats().delivered_count == 1).await;
    assert_eq!(
        delivery.delivered_endpoints.lock().expect("eps").clone(),
        vec![target_b.endpoint.clone()],
        "fast Client B MUST complete while slow Client A is still blocked"
    );

    // Release Client A -> finishes cleanly too.
    slow_release_tx
        .send(PushDeliveryOutcome::Delivered)
        .expect("release slow");
    wait_until(|| agent.stats().delivered_count == 2).await;
}

#[tokio::test]
async fn live_30_day_lease_expiry_blocks_delivery_reclaims_quota_and_sweeps_kv() {
    let hub = InMemoryNetHub::new();
    let t0 = 1_766_000_000_000u64;
    let env = Arc::new(DeterministicEnv::new(305, t0));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA7; 32]),
        107,
        107,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA8; 32]),
        108,
        108,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let delivery = Arc::new(MemoryPushDelivery::new());
    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;
    let quotas = PushAgentQuotas {
        max_regs_per_public_principal: 1,
        ..PushAgentQuotas::default()
    };
    let agent = BlindPushAgentComponent::start_with_quotas(
        Arc::clone(&agent_node.fabric),
        policy,
        quotas,
        Arc::clone(&delivery) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent");

    let (keys, watch) = make_mailbox_and_watch(210);
    let (_, _, target) = make_ua_target(108, "live-expiry");
    let watches = vec![PushMailboxWatchV1 {
        watch,
        delivery_mode: DropSubDeliveryMode::NotifyOnly,
    }];

    // Register reg #1 at T0 (fills principal cap = 1).
    assert!(matches!(
        send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0x11; 16],
                revision: 1,
                target: target.clone(),
                preview_enabled: false,
                watches: watches.clone(),
                custodian_hints: vec![agent_node.endpoint],
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));

    // While active, push delivers and reg #2 is rejected by quota.
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &keys,
            BlindPayloadV1::NotifyHint(b"before-expiry".to_vec()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put before expiry");
    wait_until(|| delivery.sent_count() == 1).await;

    let over_quota = send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: [0x22; 16],
            revision: 1,
            target: target.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: vec![agent_node.endpoint],
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert_eq!(
        over_quota,
        BlindPushRpcResp::Rejected {
            reason: PushRejectReason::QuotaExceeded
        }
    );

    // Advance virtual clock past 30-day TTL WITHOUT rebooting!
    env.advance_ms(PUSH_REGISTRATION_TTL_MS + 1_000);
    wait_until(|| agent.active_registration_count() == 0 && agent.stats().expired_evictions >= 1)
        .await;

    // Persisted ServiceKv row MUST also be pruned live.
    assert!(
        load_active_push_registrations(&agent_node.local, env.wall_clock_ms())
            .await
            .expect("load after live sweep")
            .is_empty()
    );

    // Deposit after live expiry MUST NOT deliver.
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &keys,
            BlindPayloadV1::NotifyHint(b"after-expiry".to_vec()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put after expiry");
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(delivery.sent_count(), 1);

    // Quota slot is reclaimed: reg #2 succeeds immediately!
    let reclaimed = send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
        BlindPushRpcReq::Register {
            client_reg_id: [0x22; 16],
            revision: 1,
            target: target.clone(),
            preview_enabled: false,
            watches: watches.clone(),
            custodian_hints: vec![agent_node.endpoint],
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce: 0,
        }
    })
    .await;
    assert!(matches!(reclaimed, BlindPushRpcResp::Registered { .. }));
    assert_eq!(agent.active_registration_count(), 1);
}

struct StallingPushRpcHandler {
    gate: Arc<tokio::sync::Notify>,
}

impl NodeServiceHandler for StallingPushRpcHandler {
    fn inbound_pool(&self) -> ServiceInboundPool {
        ServiceInboundPool::ControlRpc
    }

    fn max_frame_bytes(&self) -> usize {
        64 * 1024
    }

    fn handle_stream(&self, ctx: ServiceStreamContext) -> FabricFuture<'_, ()> {
        let gate = Arc::clone(&self.gate);
        Box::pin(async move {
            let _keep_stream_open = ctx;
            gate.notified().await;
        })
    }
}

#[tokio::test]
async fn push_client_timeout_serialization_third_party_custodian_privacy_and_zero_orphan_on_vapid_mismatch()
 {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(306, 1_767_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB0; 32]),
        110,
        110,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let stalling_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB1; 32]),
        111,
        111,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        false,
    )
    .await;
    let client_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB2; 32]),
        112,
        112,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let mut pub_policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    pub_policy.public_base_pow_bits = 0;
    let public_agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        pub_policy,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start public agent");
    let pub_vapid = public_agent.vapid_public_key().expect("pub vapid");

    let group = client_node
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0xC1; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create group");
    let _ = group;

    // 1. Third-party custodian hint privacy: private dedicated_nodes EndpointId MUST NOT leak
    //    into `custodian_hints` when `is_third_party_agent == true`, while self-hosted
    //    (`is_third_party_agent == false`) MAY include it!
    let private_custodian = EndpointId::from_bytes([0xDD; 32]);
    client_node
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![DedicatedBlindNodeConfig {
                endpoint: private_custodian,
                addrs: Vec::new(),
                token: None,
                label: Some("Home Dedicated".to_owned()),
            }],
            dedicated_only: false,
            auto_blind_file_max_mb: 0,
        });

    let (_, _, target) = make_ua_target(112, "client-hardening");
    let public_record = PublicPushAgentRecord::new(
        agent_node.endpoint,
        Vec::new(),
        pub_vapid,
        Some("Public Agent".to_owned()),
    )
    .expect("public record");
    let client_comp = Arc::new(PushClientComponent::with_rpc_timeout_ms(
        Arc::clone(&client_node.fabric),
        PushClientConfig {
            enabled: true,
            preview_enabled: true,
            allow_personal_on_third_party: false,
            muted_domains: BTreeSet::new(),
            custom_agent: None,
            public_directory_agents: vec![public_record.clone()],
            delivery_target: Some(target.clone()),
            max_mailboxes: None,
        },
        2_000,
    ));

    let cfg = client_comp.config();
    let third_party_watches = client_comp
        .collect_watches(&cfg, true, 64)
        .expect("collect third-party");
    assert!(
        !third_party_watches
            .custodian_hints
            .contains(&private_custodian),
        "third-party Push Agent registration MUST NEVER leak private dedicated_nodes EndpointId"
    );
    let own_agent_watches = client_comp
        .collect_watches(&cfg, false, 64)
        .expect("collect own-agent");
    assert!(
        own_agent_watches
            .custodian_hints
            .contains(&private_custodian),
        "own/custom Push Agent should still receive dedicated custodian hints"
    );

    // 2. VAPID mismatch MUST fail BEFORE registering (leaving ZERO orphaned registration on server!).
    let wrong_vapid = *blind_push::VapidKeyPair::from_sealed_seed(&[0xEE; 32])
        .expect("wrong vapid")
        .public_key_bytes();
    let mismatched_rec = PublicPushAgentRecord::new(
        agent_node.endpoint,
        Vec::new(),
        wrong_vapid,
        Some("Mismatched".to_owned()),
    )
    .expect("mismatched");
    let mut cfg_bad = client_comp.config();
    cfg_bad.public_directory_agents = vec![mismatched_rec];
    client_comp.set_config(cfg_bad);
    assert_eq!(
        client_comp.sync_registration().await,
        Err(PushClientError::VapidKeyMismatch)
    );
    assert_eq!(
        public_agent.active_registration_count(),
        0,
        "VapidKeyMismatch MUST leave ZERO orphaned registration on the server"
    );

    // 3. Concurrent `sync_registration()` calls serialize monotonically without StaleRevision races!
    let mut cfg_good = client_comp.config();
    cfg_good.public_directory_agents = vec![public_record];
    client_comp.set_config(cfg_good);
    let mut join_set = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let comp = Arc::clone(&client_comp);
        join_set.spawn(async move { comp.sync_registration().await });
    }
    while let Some(res) = join_set.join_next().await {
        let st = res.expect("join sync").expect("concurrent sync ok");
        assert!(matches!(st, PushClientStatus::Registered { .. }));
    }
    assert_eq!(public_agent.active_registration_count(), 1);

    // 4. Stalled remote Push Agent triggers deterministic `PushClientError::Timeout` via EnvPort!
    let stall_gate = Arc::new(tokio::sync::Notify::new());
    let stall_handler = Arc::new(StallingPushRpcHandler {
        gate: Arc::clone(&stall_gate),
    });
    let ch = blind_push_service_channel_name().expect("ch");
    let _stall_guard = stalling_node
        .fabric
        .register_service_handler(
            ch,
            Arc::downgrade(&stall_handler) as std::sync::Weak<dyn NodeServiceHandler>,
        )
        .expect("register stalling handler");
    let stall_record = PublicPushAgentRecord::new(
        stalling_node.endpoint,
        Vec::new(),
        pub_vapid,
        Some("Stalling".to_owned()),
    )
    .expect("stall record");
    let mut cfg_stall = client_comp.config();
    cfg_stall.public_directory_agents = vec![stall_record];
    client_comp.set_config(cfg_stall);

    let comp_for_task = Arc::clone(&client_comp);
    let sync_task = tokio::spawn(async move { comp_for_task.sync_registration().await });
    // Let the client open the stream and block waiting for the challenge frame.
    tokio::time::sleep(Duration::from_millis(30)).await;
    env.advance_ms(2_500);
    let timeout_res = sync_task.await.expect("join timeout task");
    assert_eq!(
        timeout_res,
        Err(PushClientError::Timeout),
        "stalled Push Agent stream MUST time out cleanly via EnvPort"
    );
    stall_gate.notify_waiters();
}

#[tokio::test]
async fn delivery_413_retry_rechecks_revocation_handles_gone_and_429_avoids_zombie_coalesce_slot() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(307, 1_768_000_000_000));
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB4; 32]),
        114,
        114,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB5; 32]),
        115,
        115,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    // Part A: 413 retry MUST be aborted if token is revoked while initial delivery is in flight!
    let (started_tx_a, started_rx_a) = tokio::sync::oneshot::channel();
    let (release_tx_a, release_rx_a) = tokio::sync::oneshot::channel();
    let gated_a = Arc::new(GatedGoneDelivery {
        sent: Mutex::new(Vec::new()),
        gate_first: Mutex::new(Some(release_rx_a)),
        first_started: Mutex::new(Some(started_tx_a)),
        next_outcomes: Mutex::new(std::collections::VecDeque::new()),
    });
    let agent_a = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        PushAgentPolicy::private_default("mailto:ops@example.org"),
        Arc::clone(&gated_a) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent A");

    let tok_issued = agent_node
        .fabric
        .create_scoped_blind_access_token(
            "revoke-413".to_owned(),
            None,
            BlindAccessTokenScope::PushAgent,
        )
        .await
        .expect("issue token");
    let domain = AccessDomainId::from_bytes([0xD1; 32]);
    let phase = PhaseSecret::from_bytes([0xD2; 32]);
    let user_id = UserId::from_bytes([0xD3; 32]);
    let notify_keys = derive_notify_blind_mailbox(domain, &phase, user_id);
    let (notify_watch, _) = peer_fabric::derive_domain_notify_watch(domain, &phase, user_id);
    let watches = vec![PushMailboxWatchV1 {
        watch: notify_watch.clone(),
        delivery_mode: DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES),
    }];
    let (_, _, target) = make_ua_target(115, "413-revoke");

    assert!(matches!(
        send_raw_rpc(&client.fabric, agent_node.endpoint, |ch| {
            let rid = [0x41; 16];
            let hints = vec![agent_node.endpoint];
            let digest = push_register_op_digest(rid, 1, &target, true, &watches, &hints);
            let (cred, _) = client.fabric.build_blind_admission_credential_for_target(
                agent_node.endpoint,
                ch.nonce,
                digest,
                Some(&tok_issued.token),
            );
            BlindPushRpcReq::Register {
                client_reg_id: rid,
                revision: 1,
                target: target.clone(),
                preview_enabled: true,
                watches: watches.clone(),
                custodian_hints: hints,
                credential: cred,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));

    let hint1 = NotificationHintV1::new_clamped(
        [11; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Ops",
        None,
        "Alice",
        "413 revoke guard",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint1.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 1");
    started_rx_a.await.expect("delivery A started");

    // Revoke token while initial delivery is in flight, then return 413 PayloadTooLarge!
    assert!(
        agent_node
            .fabric
            .revoke_blind_access_token(tok_issued.info.token_id)
            .await
            .expect("revoke")
    );
    release_tx_a
        .send(PushDeliveryOutcome::PayloadTooLarge)
        .expect("release 413");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        gated_a.sent.lock().expect("sent").len(),
        1,
        "413 Tickle retry MUST NOT fire after live token revocation"
    );
    assert_eq!(agent_a.stats().payload_too_large_downgrades, 0);
    agent_a.shutdown();

    // Part B + C: (B) 413 -> Tickle retry returning 410 Gone removes registration; (C) 429
    // returning after Unregister MUST NOT recreate a zombie CoalesceSlot!
    let (started_tx_c, started_rx_c) = tokio::sync::oneshot::channel();
    let (release_tx_c, release_rx_c) = tokio::sync::oneshot::channel();
    let gated_bc = Arc::new(GatedGoneDelivery {
        sent: Mutex::new(Vec::new()),
        gate_first: Mutex::new(Some(release_rx_c)),
        first_started: Mutex::new(Some(started_tx_c)),
        next_outcomes: Mutex::new(
            vec![
                PushDeliveryOutcome::PayloadTooLarge,
                PushDeliveryOutcome::Gone,
            ]
            .into(),
        ),
    });
    let mut pub_pol = PushAgentPolicy::public_default("mailto:ops@example.org");
    pub_pol.public_base_pow_bits = 0;
    let agent_bc = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        pub_pol,
        Arc::clone(&gated_bc) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start agent BC");

    // First test Part C (uses the gated first delivery): Unregister while in flight, then return 429.
    assert!(matches!(
        send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0x42; 16],
                revision: 1,
                target: target.clone(),
                preview_enabled: true,
                watches: watches.clone(),
                custodian_hints: vec![agent_node.endpoint],
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    let hint2 = NotificationHintV1::new_clamped(
        [12; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Ops",
        None,
        "Bob",
        "429 zombie guard",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint2.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 2");
    started_rx_c.await.expect("delivery C started");

    assert_eq!(
        send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Unregister {
                client_reg_id: [0x42; 16],
                revision: 2,
                credential: BlindAdmissionCredentialV1::Public,
            }
        })
        .await,
        BlindPushRpcResp::Unregistered
    );
    assert_eq!(agent_bc.coalesce_slot_count(), 0);
    release_tx_c
        .send(PushDeliveryOutcome::RateLimited {
            retry_after_ms: Some(15_000),
        })
        .expect("release 429");
    wait_until(|| agent_bc.stats().rate_limited_count == 1).await;
    assert_eq!(
        agent_bc.coalesce_slot_count(),
        0,
        "late 429 RateLimited after Unregister MUST NOT allocate a zombie CoalesceSlot"
    );

    // Part B: 413 -> Tickle retry returning 410 Gone MUST remove the registration cleanly!
    env.advance_ms(4_000);
    assert!(matches!(
        send_raw_rpc(&client.fabric, agent_node.endpoint, |_| {
            BlindPushRpcReq::Register {
                client_reg_id: [0x43; 16],
                revision: 1,
                target: target.clone(),
                preview_enabled: true,
                watches: watches.clone(),
                custodian_hints: vec![agent_node.endpoint],
                credential: BlindAdmissionCredentialV1::Public,
                pow_nonce: 0,
            }
        })
        .await,
        BlindPushRpcResp::Registered { .. }
    ));
    let hint3 = NotificationHintV1::new_clamped(
        [13; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Ops",
        None,
        "Carol",
        "413 retry gone",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint3.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 3");
    wait_until(|| {
        agent_bc.stats().payload_too_large_downgrades == 1
            && agent_bc.stats().gone_removed_count == 1
    })
    .await;
    assert_eq!(
        agent_bc.active_registration_count(),
        0,
        "410 Gone returned by 413 Tickle retry MUST remove the registration"
    );
}

#[tokio::test]
async fn set_policy_preserves_coalesced_flush_live_clock_rollback_clamps_and_sync_unlock_checks_lock()
 {
    let initial_wall = 1_750_000_000_000u64;
    let env = Arc::new(DeterministicEnv::new(140, initial_wall));
    let hub = InMemoryNetHub::new();
    let agent_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x8C; 32]),
        1,
        140,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x8D; 32]),
        2,
        141,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let delivery = Arc::new(MemoryPushDelivery::new());
    let agent = BlindPushAgentComponent::start(
        Arc::clone(&agent_node.fabric),
        PushAgentPolicy::public_default("mailto:ops@example.org"),
        Arc::clone(&delivery) as Arc<dyn PushDeliveryPort>,
    )
    .await
    .expect("start push agent");

    let domain = AccessDomainId::from_bytes([0x8E; 32]);
    let (notify_keys, notify_watch) = make_mailbox_and_watch(1400);
    let watches = vec![PushMailboxWatchV1 {
        watch: notify_watch,
        delivery_mode: DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES),
    }];
    let (ua_sk, ua_auth, target) = make_ua_target(142, "coalesce-policy");

    let reg_resp = send_raw_rpc(&client.fabric, agent_node.endpoint, |ch| {
        let rid = [0x51; 16];
        let hints = vec![agent_node.endpoint];
        let digest = push_register_op_digest(rid, 1, &target, true, &watches, &hints);
        let pow_nonce = solve_push_pow(
            agent_node.endpoint,
            client.endpoint,
            ch.nonce,
            1,
            digest,
            ch.required_pow_bits,
        );
        BlindPushRpcReq::Register {
            client_reg_id: rid,
            revision: 1,
            target: target.clone(),
            preview_enabled: true,
            watches: watches.clone(),
            custodian_hints: hints,
            credential: BlindAdmissionCredentialV1::Public,
            pow_nonce,
        }
    })
    .await;
    assert!(matches!(reg_resp, BlindPushRpcResp::Registered { .. }));

    // 1. Trigger immediate delivery #1, then immediate burst event #2 (arms 3s coalesce timer).
    let hint1 = NotificationHintV1::new_clamped(
        [1; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Room",
        None,
        "Alice",
        "first",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint1.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 1");
    wait_until(|| delivery.sent_count() == 1).await;

    let hint2 = NotificationHintV1::new_clamped(
        [2; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Room",
        None,
        "Alice",
        "coalesced-during-policy-update",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint2.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 2");
    wait_until(|| agent.stats().coalesced_events == 1).await;

    // Live policy edit while coalesce timer is armed (disables preview forwarding while keeping
    // registration alive): MUST NOT wedge `timer_armed`!
    let mut updated_policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    updated_policy.allow_preview_forwarding = false;
    agent.set_policy(updated_policy).await.expect("set policy");

    // Advance past 3s coalesce window -> coalesced event MUST flush under the updated policy
    // (downgraded to Tickle!) and subsequent events must continue delivering normally!
    env.advance_ms(3_500);
    wait_until(|| delivery.sent_count() == 2).await;
    let sent = delivery.sent_requests();
    let second_req = &sent[1];
    let second_plain = decrypt_webpush_aes128gcm(&ua_sk, &ua_auth, &second_req.encrypted_body)
        .expect("decrypt RFC8291 second");
    assert_eq!(second_plain.len(), PUSH_BUCKET_TICKLE_BYTES);
    assert!(matches!(
        PushFrameV1::unpack(&second_plain).expect("unpack tickle"),
        PushFrameV1::Tickle { .. }
    ));

    // Advance past second cooldown and send event #3 to prove slot is completely unwedged.
    env.advance_ms(3_500);
    let hint3 = NotificationHintV1::new_clamped(
        [3; 16],
        *domain.as_bytes(),
        HintKind::DirectMessage,
        "Room",
        None,
        "Alice",
        "post-policy-delivery",
        None,
    );
    let _ = client
        .fabric
        .drop_put_blind(
            agent_node.endpoint,
            &notify_keys,
            BlindPayloadV1::NotifyHint(hint3.to_canonical_bytes()),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 3");
    wait_until(|| delivery.sent_count() == 3).await;

    // 2. Live backward wall-clock jump (rollback by 10 days while running) MUST clamp existing
    //    lease downward in both memory and ServiceKv rather than extending it to 40 days!
    let rollback_ms = 10 * 24 * 3600 * 1000u64;
    let rolled_back_wall = initial_wall - rollback_ms;
    env.jump_wall_clock_ms(rolled_back_wall);
    let _ = agent.sweep_expired().await;
    let persisted = load_active_push_registrations(&agent_node.local, rolled_back_wall)
        .await
        .expect("load active regs after rollback clamp");
    assert_eq!(persisted.len(), 1);
    assert_eq!(
        persisted[0].expires_at_wall_ms,
        rolled_back_wall + PUSH_REGISTRATION_TTL_MS,
        "live backward clock jump MUST clamp persisted lease expiry to now + 30d"
    );

    // Advancing 30 days from the rolled-back clock (which is STILL 10 days earlier than the
    // original pre-rollback expiry!) MUST now expire and reclaim the registration!
    env.jump_wall_clock_ms(rolled_back_wall + PUSH_REGISTRATION_TTL_MS + 1);
    assert_eq!(agent.sweep_expired().await, 1);
    assert_eq!(agent.active_registration_count(), 0);

    // 3. `sync_after_unlock()` while node is locked MUST fail closed instead of clearing `locked`.
    agent_node.fabric.lock().await.expect("lock agent");
    assert!(
        agent.sync_after_unlock().await.is_err(),
        "sync_after_unlock() MUST fail closed while LocalNode is locked"
    );
    assert!(agent.vapid_public_key().is_none());
    agent_node.fabric.unlock().await.expect("unlock agent");
    agent.sync_after_unlock().await.expect("sync after unlock");
    assert!(agent.vapid_public_key().is_some());
}

#[tokio::test]
async fn push_client_unregisters_previous_agent_on_disable_custom_switch_and_dedicated_only() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(301, 1_760_000_000_000));

    let agent_a_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA1; 32]),
        1,
        151,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let agent_b_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA2; 32]),
        2,
        152,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client_node = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xA3; 32]),
        3,
        153,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;

    let mut policy = PushAgentPolicy::public_default("mailto:ops@example.org");
    policy.public_base_pow_bits = 0;

    let agent_a = BlindPushAgentComponent::start(
        Arc::clone(&agent_a_node.fabric),
        policy.clone(),
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start agent A");
    let agent_b = BlindPushAgentComponent::start(
        Arc::clone(&agent_b_node.fabric),
        policy,
        Arc::new(MemoryPushDelivery::new()),
    )
    .await
    .expect("start agent B");

    let vapid_a = agent_a.vapid_public_key().expect("vapid A");
    let vapid_b = agent_b.vapid_public_key().expect("vapid B");

    let _group = client_node
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0xD1; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create group domain");

    let rec_a = PublicPushAgentRecord::new(
        agent_a_node.endpoint,
        Vec::new(),
        vapid_a,
        Some("Agent A".to_owned()),
    )
    .expect("rec A");
    let rec_b = PublicPushAgentRecord::new(
        agent_b_node.endpoint,
        Vec::new(),
        vapid_b,
        Some("Agent B".to_owned()),
    )
    .expect("rec B");
    let invite_a = PrivatePushAgentInvite {
        agent: rec_a.clone(),
        token: None,
    };
    let invite_b = PrivatePushAgentInvite {
        agent: rec_b,
        token: None,
    };
    let (_, _, target) = make_ua_target(154, "unregister-lifecycle");

    let client = PushClientComponent::new(
        Arc::clone(&client_node.fabric),
        PushClientConfig {
            enabled: true,
            preview_enabled: false,
            allow_personal_on_third_party: false,
            muted_domains: BTreeSet::new(),
            custom_agent: Some(invite_a),
            public_directory_agents: vec![rec_a.clone()],
            delivery_target: Some(target.clone()),
            max_mailboxes: None,
        },
    );

    // 1. Register on custom Agent A.
    let status_a = client.sync_registration().await.expect("register agent A");
    assert!(matches!(
        status_a,
        PushClientStatus::Registered { agent_endpoint, .. } if agent_endpoint == agent_a_node.endpoint
    ));
    assert_eq!(agent_a.active_registration_count(), 1);
    assert_eq!(agent_b.active_registration_count(), 0);
    assert_eq!(
        client.active_registration().map(|r| r.endpoint),
        Some(agent_a_node.endpoint)
    );

    // 2. Switch custom agent A -> B: previous Agent A MUST be unregistered automatically!
    let mut cfg = client.config();
    cfg.custom_agent = Some(invite_b);
    client.set_config(cfg);
    let status_b = client.sync_registration().await.expect("switch to agent B");
    assert!(matches!(
        status_b,
        PushClientStatus::Registered { agent_endpoint, .. } if agent_endpoint == agent_b_node.endpoint
    ));
    assert_eq!(
        agent_a.active_registration_count(),
        0,
        "switching custom agent MUST unregister previous Agent A"
    );
    assert_eq!(agent_b.active_registration_count(), 1);
    assert_eq!(
        client.active_registration().map(|r| r.endpoint),
        Some(agent_b_node.endpoint)
    );

    // 3. Disable push (`enabled = false`): Agent B MUST be unregistered cleanly!
    let mut cfg = client.config();
    cfg.enabled = false;
    client.set_config(cfg);
    client
        .unregister_active_if_registered()
        .await
        .expect("unregister active on disable");
    assert_eq!(
        agent_b.active_registration_count(),
        0,
        "disabling push MUST unregister active Agent B"
    );
    assert_eq!(client.status(), PushClientStatus::Disabled);
    assert!(client.active_registration().is_none());

    // 4. Re-enable with custom Agent B, then disable via `sync_registration()` directly.
    let mut cfg = client.config();
    cfg.enabled = true;
    client.set_config(cfg);
    let _ = client
        .sync_registration()
        .await
        .expect("re-register agent B");
    assert_eq!(agent_b.active_registration_count(), 1);

    let mut cfg = client.config();
    cfg.enabled = false;
    client.set_config(cfg);
    assert_eq!(
        client.sync_registration().await,
        Err(PushClientError::Disabled)
    );
    assert_eq!(client.status(), PushClientStatus::Disabled);
    assert_eq!(
        agent_b.active_registration_count(),
        0,
        "sync_registration with enabled=false MUST unregister previous Agent B"
    );

    // 5. Re-enable using public directory Agent A (`custom_agent = None`), then enable
    //    `blind_dedicated_only`: MUST unregister public Agent A and fail closed!
    let mut cfg = client.config();
    cfg.enabled = true;
    cfg.custom_agent = None;
    cfg.public_directory_agents = vec![rec_a];
    client.set_config(cfg);
    let pub_status = client
        .sync_registration()
        .await
        .expect("register public Agent A");
    assert!(matches!(
        pub_status,
        PushClientStatus::Registered { agent_endpoint, .. } if agent_endpoint == agent_a_node.endpoint
    ));
    assert_eq!(agent_a.active_registration_count(), 1);

    client_node
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: Vec::new(),
            dedicated_only: true,
            auto_blind_file_max_mb: 0,
        });
    assert_eq!(
        client.sync_registration().await,
        Err(PushClientError::DedicatedOnlyBlocked)
    );
    assert_eq!(client.status(), PushClientStatus::BlockedByDedicatedOnly);
    assert_eq!(
        agent_a.active_registration_count(),
        0,
        "enabling blind_dedicated_only MUST unregister previous public directory Agent A"
    );
    assert!(client.active_registration().is_none());

    // 6. Re-enable public Agent A, then clear device subscription (`delivery_target = None`):
    //    MUST unregister Agent A cleanly!
    client_node
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy::default());
    let _ = client
        .sync_registration()
        .await
        .expect("re-register public Agent A");
    assert_eq!(agent_a.active_registration_count(), 1);

    client.update_config(|cfg| {
        cfg.delivery_target = None;
    });
    assert!(
        !matches!(client.status(), PushClientStatus::Registered { .. }),
        "clearing delivery_target must not leave status as Registered"
    );
    assert_eq!(
        client.sync_registration().await,
        Err(PushClientError::MissingDeliveryTarget)
    );
    assert_eq!(
        agent_a.active_registration_count(),
        0,
        "clearing delivery_target MUST unregister active Agent A"
    );
    assert!(client.active_registration().is_none());

    // 7. Disabling push when the legacy Push Agent is Off (returns `Rejected { Disabled }`) MUST
    //    preserve `PushClientStatus::Disabled` AND clear persisted `last_agent_endpoint` so future
    //    syncs do not repeatedly dial the disabled/dead legacy agent.
    let (_, _, target_7) = make_ua_target(199, "disabled-agent-cleanup");
    client.update_config(|cfg| {
        cfg.delivery_target = Some(target_7);
    });
    let _ = client
        .sync_registration()
        .await
        .expect("re-register public Agent A before turning it Off");
    agent_a
        .set_policy(PushAgentPolicy::off())
        .await
        .expect("turn Agent A Off");
    client.update_config(|cfg| {
        cfg.enabled = false;
    });
    assert!(client.unregister_active_if_registered().await.is_err());
    assert_eq!(
        client.status(),
        PushClientStatus::Disabled,
        "Rejected Unregister while disabled MUST preserve Disabled status"
    );
    assert!(
        client
            .unregister_active_if_registered()
            .await
            .expect("second unregister should see cleared persisted endpoint")
            .is_none(),
        "persisted last_agent_endpoint MUST be cleared after best-effort disable attempt"
    );
}
