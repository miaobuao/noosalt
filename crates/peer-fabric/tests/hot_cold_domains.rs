//! Hot-set / cold-domain Gossip & BlindDrop subscription lifecycle suite.
//!
//! Covers:
//! 1. Hot-set cap (`hot_domain_limit`) + Personal domain pinning + zero persistent Gossip/Blind
//!    overhead for cold domains across boot, reboot, and lock/unlock.
//! 2. Exact LRU refresh signals (`AcceptOutcome::Admitted`, `subscribe_ephemeral`, `touch_domain_hot`)
//!    with strict zero pollution from `AlreadyKnown` pushes, empty reconciles, or matching digests.
//! 3. Persisted `DomainActivityEntryV1` recovery, fail-closed corrupt rows, and linear storage
//!    version gate enforcement on `FabricBucket::DomainActivity`.
//! 4. Incremental `BlindDrop::Subscribe` `AddBuckets`/`RemoveBuckets` over live streams with zero
//!    reconnect, backlog + live push delivery, removed-bucket cutoff, and fail-closed forged auth
//!    rejection.
//! 5. Cold-domain short-connection exponential-backoff patrol queue, automatic promotion on genuine
//!    new record admission, `NetworkChanged` reset, and `dedicated_only` / `lock()` isolation.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use node_substrate::hal::{AlpnId, KvNamespace, KvWriteOp, MeshEvent, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DeviceIdentity, EndpointId,
    EnvPort, GrantableRole, HalError, InlinePayload, LocalNode, NodeError, ObjectFlags,
    ObjectGenesisV1, RecordPayloadV1, SpaceId, TopicScope, TypeId, UserIdentity, WireValue,
    WritePolicy,
};
use peer_fabric::{
    AppendRecordRequest, BlindAdmissionCredentialV1, BlindChunkQuotaPolicy, BlindCipherEnvelopeV1,
    BlindClientRoutingPolicy, BlindCustodianAccessPolicy, BlindCustodianPolicy,
    BlindDropCustodianMode, BlindDropStreamKind, BlindDropSubChallenge, BlindDropSubControlFrame,
    BlindDropSubReq, BlindMailboxKeys, BlindMailboxSubAuth, BlindPayloadV1,
    COLD_PATROL_INITIAL_INTERVAL_MS, COLD_PATROL_MAX_INTERVAL_MS, ConnectionPreambleV1,
    DedicatedBlindNodeConfig, DomainGenesisSpec, DropBucketId, DropBucketRange,
    DropBucketWatermark, DropCursorState, DropEnvelopeV1, DropPutDecision, DropQuotaPolicy,
    DropStreamFrame, DropSubscribeCursor, DropTtlMs, FabricCeremonies, FabricDataPlane,
    FabricError, FabricEvent, FabricNode, MAX_COLD_PATROL_ITEMS_PER_PULL,
    MAX_DROP_BUCKETS_PER_STREAM, PeerCaps, PeerLinkReq, PeerLinkResp, PeerLinkServerHandshake,
    ProtocolFlags, SPACEKERNEL_ALPN, SessionHandshakeAckV1, StorageClass, StreamOpenHeaderV1,
    derive_domain_blind_mailbox, derive_user_blind_mailbox,
};

const FABRIC_BUCKET_META: u8 = 0;
const FABRIC_BUCKET_DOMAIN_ACTIVITY: u8 = 10;
const FABRIC_META_KEY_STORE_VERSION: &[u8] = b"fabric_store_version";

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
    async fn boot_with_limit(
        hub: &InMemoryNetHub,
        user: UserIdentity,
        dev_seed: u8,
        endpoint_tag: u8,
        storage_class: StorageClass,
        env: Arc<DeterministicEnv>,
        hot_limit: usize,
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
        let drop_mode = if storage_class == StorageClass::Ephemeral {
            BlindDropCustodianMode::Off
        } else {
            BlindDropCustodianMode::Active
        };
        let fabric = FabricNode::boot_with_hot_domain_limit(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(64 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
            drop_mode,
            hot_limit,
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

    async fn reboot_with_limit(
        &self,
        hub: &InMemoryNetHub,
        storage_class: StorageClass,
        env: Arc<DeterministicEnv>,
        hot_limit: usize,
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
        let drop_mode = if storage_class == StorageClass::Ephemeral {
            BlindDropCustodianMode::Off
        } else {
            BlindDropCustodianMode::Active
        };
        let fabric = FabricNode::boot_with_hot_domain_limit(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(64 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
            drop_mode,
            hot_limit,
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

    fn shutdown(&mut self) {
        for h in self.tasks.drain(..) {
            h.abort();
        }
    }
}

fn domain_id(tag: u8, idx: u16) -> AccessDomainId {
    let mut b = [0u8; 32];
    b[0] = tag;
    b[30..32].copy_from_slice(&idx.to_be_bytes());
    AccessDomainId::from_bytes(b)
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

fn domain_mailbox_keys(node: &TestNode, domain: AccessDomainId) -> BlindMailboxKeys {
    let st = node
        .local
        .domain_state(domain)
        .expect("state")
        .expect("exists");
    let sec = node
        .local
        .domain_phase_secret(domain, st.head())
        .expect("sec")
        .expect("present");
    derive_domain_blind_mailbox(domain, &sec)
}

fn user_inbox_keys(node: &TestNode, domain: AccessDomainId) -> BlindMailboxKeys {
    let st = node
        .local
        .domain_state(domain)
        .expect("state")
        .expect("exists");
    let sec = node
        .local
        .domain_phase_secret(domain, st.head())
        .expect("sec")
        .expect("present");
    derive_user_blind_mailbox(domain, &sec, node.user.user_id())
}

async fn create_shared_domain(
    owner: &TestNode,
    domain: AccessDomainId,
    members: BTreeMap<node_substrate::UserId, GrantableRole>,
) -> (node_substrate::ObjectId, node_substrate::RecordId) {
    owner
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: members,
        })
        .await
        .expect("create domain");
    let payload = RecordPayloadV1::Inline(InlinePayload::new(b"genesis".to_vec()).expect("p"));
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.note@1").expect("type id"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: owner.user.user_id(),
        creation_nonce: *domain.as_bytes(),
        initial_content_root: Some(payload.content_root()),
    };
    owner
        .fabric
        .create_object(domain, spec, Some(payload), BoundedCanonicalSet::empty())
        .await
        .expect("create root object")
}

async fn send_raw_peer_rpc(
    client: &Arc<LocalNode>,
    target_ep: EndpointId,
    req: PeerLinkReq,
) -> PeerLinkResp {
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = client
        .raw_net()
        .connect(target_ep, alpn)
        .await
        .expect("connect");
    let stream0 = conn.open_bi().await.expect("open handshake stream");
    let caps = PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(64 * 1024).expect("nz"),
        ProtocolFlags::V1,
    );
    let (init, hello) = client
        .start_handshake(target_ep, caps.to_canonical_bytes())
        .expect("start handshake");
    stream0
        .send_frame(Bytes::from(
            ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let resp_bytes = stream0
        .recv_frame()
        .await
        .expect("recv auth")
        .expect("some auth");
    let PeerLinkServerHandshake::Auth(resp_auth) =
        PeerLinkServerHandshake::from_canonical_bytes(&resp_bytes).expect("decode auth")
    else {
        panic!("expected PeerLinkServerHandshake::Auth");
    };
    let (_, client_sig) = client
        .finish_initiator_handshake(init, &resp_auth)
        .expect("finish handshake");
    stream0
        .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
        .await
        .expect("send sig");
    let ack_bytes = stream0
        .recv_frame()
        .await
        .expect("recv ack")
        .expect("some ack");
    SessionHandshakeAckV1::from_canonical_bytes(&ack_bytes).expect("decode ack");
    stream0.close().await;

    let rpc_stream = conn.open_bi().await.expect("open rpc stream");
    rpc_stream
        .send_frame(Bytes::from(
            StreamOpenHeaderV1::ControlRpc.to_canonical_bytes(),
        ))
        .await
        .expect("send header");
    rpc_stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send req");
    let reply_bytes = rpc_stream
        .recv_frame()
        .await
        .expect("recv reply")
        .expect("some reply");
    rpc_stream.close().await;
    conn.close().await;
    PeerLinkResp::from_canonical_bytes(&reply_bytes).expect("decode resp")
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn hot_set_cap_personal_pinning_and_zero_cold_overhead_across_reboot() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(101, 1_760_000_000_000));

    let alice_user = UserIdentity::from_seed([0x11; 32]);
    let custodian_user = UserIdentity::from_seed([0x99; 32]);
    let custodian = TestNode::boot_with_limit(
        &hub,
        custodian_user,
        0x91,
        0x92,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        32,
    )
    .await;
    let mut alice = TestNode::boot_with_limit(
        &hub,
        alice_user.clone(),
        0x12,
        0x13,
        StorageClass::Durable,
        Arc::clone(&env),
        8,
    )
    .await;
    alice.fabric.set_blind_anchors([custodian.endpoint]);

    // 1. Create Personal domain FIRST (lowest activity tick) + 40 additional domains.
    let personal = SpaceId::personal(alice.user.user_id()).default_domain();
    let _ = create_shared_domain(&alice, personal, BTreeMap::new()).await;

    let mut other_domains = Vec::with_capacity(40);
    for idx in 0u16..40 {
        let dom = domain_id(0xA1, idx);
        let _ = create_shared_domain(&alice, dom, BTreeMap::new()).await;
        other_domains.push(dom);
    }

    alice.fabric.run_drop_maintenance_tick().await;

    let hot_before = alice.fabric.hot_domains_snapshot().expect("hot snapshot");
    let cold_before = alice.fabric.cold_domains_snapshot().expect("cold snapshot");
    let gossip_before = alice.fabric.active_gossip_domain_topics();
    assert!(
        hot_before.contains(&personal),
        "Personal domain MUST always be pinned hot regardless of LRU age"
    );
    assert_eq!(hot_before.len(), 9, "Personal + top-8 LRU = 9 hot domains");
    assert_eq!(cold_before.len(), 32, "32 remaining domains MUST be cold");
    assert_eq!(
        gossip_before, hot_before,
        "active Gossip DomainRoot topics MUST match hot set exactly (0 cold topics)"
    );
    // The 8 most recently created domains are `other_domains[32..40]`.
    for &expected_hot in &other_domains[32..40] {
        assert!(hot_before.contains(&expected_hot));
    }
    for &expected_cold in &other_domains[0..32] {
        assert!(!gossip_before.contains(&expected_cold));
    }

    let subs_before = alice.fabric.subscribed_drop_buckets_snapshot().await;
    let cust_buckets = subs_before
        .get(&custodian.endpoint)
        .expect("custodian subscription active");
    let mut subscribed_domain_mailboxes = 0usize;
    for &dom in std::iter::once(&personal).chain(other_domains.iter()) {
        let dm = domain_mailbox_keys(&alice, dom).mailbox_id;
        let um = user_inbox_keys(&alice, dom).mailbox_id;
        if hot_before.contains(&dom) {
            assert!(
                cust_buckets.contains(&dm),
                "hot domain {dom:?} mailbox MUST be subscribed"
            );
            assert!(
                cust_buckets.contains(&um),
                "hot domain {dom:?} user inbox MUST be subscribed"
            );
            subscribed_domain_mailboxes += 1;
        } else {
            assert!(
                !cust_buckets.contains(&dm),
                "cold domain {dom:?} MUST have 0 persistent BlindDrop domain subscriptions"
            );
            assert!(
                !cust_buckets.contains(&um),
                "cold domain {dom:?} MUST have 0 persistent BlindDrop user subscriptions"
            );
        }
    }
    assert_eq!(
        subscribed_domain_mailboxes, 9,
        "strictly <= 9 subscribed BlindDrop domain mailboxes"
    );

    // 2. Lock -> 0 Gossip topics & 0 Blind subscriptions; Unlock -> restores ONLY the 9 hot domains.
    alice.fabric.lock().await.expect("lock alice");
    assert!(
        alice.fabric.active_gossip_domain_topics().is_empty(),
        "locked node MUST have 0 active Gossip topics"
    );
    assert!(
        alice
            .fabric
            .subscribed_drop_buckets_snapshot()
            .await
            .is_empty(),
        "locked node MUST have 0 persistent BlindDrop subscriptions"
    );
    alice.fabric.unlock().await.expect("unlock alice");
    assert_eq!(
        alice.fabric.active_gossip_domain_topics(),
        hot_before,
        "unlock MUST rejoin ONLY the hot set, never all 41 domains"
    );

    // 3. Cold reboot with hot_domain_limit = 8 -> preserves EXACT hot set and <= 9 topics/mailboxes.
    alice.shutdown();
    let alice2 = alice
        .reboot_with_limit(&hub, StorageClass::Durable, Arc::clone(&env), 8)
        .await;
    alice2.fabric.set_blind_anchors([custodian.endpoint]);
    alice2.fabric.run_drop_maintenance_tick().await;

    let hot_after = alice2.fabric.hot_domains_snapshot().expect("hot after");
    let gossip_after = alice2.fabric.active_gossip_domain_topics();
    assert_eq!(
        hot_after, hot_before,
        "exact Personal + top-8 hot set MUST survive reboot"
    );
    assert_eq!(
        gossip_after, hot_before,
        "post-reboot Gossip topics MUST remain strictly <= 9 with 0 cold domains"
    );
    let subs_after = alice2.fabric.subscribed_drop_buckets_snapshot().await;
    let cust_buckets_after = subs_after
        .get(&custodian.endpoint)
        .expect("custodian subscription after reboot");
    for &cold_dom in &other_domains[0..32] {
        assert!(!cust_buckets_after.contains(&domain_mailbox_keys(&alice2, cold_dom).mailbox_id));
        assert!(!cust_buckets_after.contains(&user_inbox_keys(&alice2, cold_dom).mailbox_id));
    }
    assert!(cust_buckets_after.contains(&domain_mailbox_keys(&alice2, personal).mailbox_id));
}

#[tokio::test]
async fn exact_lru_refresh_signals_and_zero_pollution_on_empty_reconcile_or_already_known() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_760_000_000_000));

    let alice = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x21; 32]),
        0x22,
        0x23,
        StorageClass::Durable,
        Arc::clone(&env),
        3,
    )
    .await;
    let bob = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x31; 32]),
        0x32,
        0x33,
        StorageClass::Durable,
        Arc::clone(&env),
        32,
    )
    .await;
    exchange_user_controls(&[&alice, &bob]).await;
    alice.fabric.add_peer(bob.endpoint);
    bob.fabric.add_peer(alice.endpoint);

    let personal = SpaceId::personal(alice.user.user_id()).default_domain();
    let _ = create_shared_domain(&alice, personal, BTreeMap::new()).await;

    let mut shared_domains = Vec::new();
    let mut shared_objects = Vec::new();
    let mut shared_genesis_recs = Vec::new();
    for idx in 0u16..5 {
        let dom = domain_id(0xB1, idx);
        let mut members = BTreeMap::new();
        members.insert(bob.user.user_id(), GrantableRole::Editor);
        let (oid, gen_rid) = create_shared_domain(&alice, dom, members).await;
        bob.fabric
            .sync_with_peer(alice.endpoint, dom)
            .await
            .expect("bob sync initial domain");
        shared_domains.push(dom);
        shared_objects.push(oid);
        shared_genesis_recs.push(gen_rid);
    }

    // With hot_limit = 3, Personal + D2, D3, D4 are hot; D0, D1 are cold.
    let hot0 = alice.fabric.hot_domains_snapshot().expect("hot0");
    assert_eq!(
        hot0,
        BTreeSet::from([
            personal,
            shared_domains[2],
            shared_domains[3],
            shared_domains[4],
        ])
    );
    assert_eq!(alice.fabric.active_gossip_domain_topics(), hot0);

    // 1. Signal #1: real new record admitted on cold D0 promotes D0 and evicts coldest hot D2.
    let d0 = shared_domains[0];
    let d1 = shared_domains[1];
    let d2 = shared_domains[2];
    let d0_tick_before = alice.fabric.domain_activity_tick(d0).expect("d0 tick");
    let _new_rid = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d0,
            object: shared_objects[0],
            parents: BoundedCanonicalSet::singleton(shared_genesis_recs[0]).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"real-new-msg".to_vec()).expect("p"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob append on d0");
    alice
        .fabric
        .sync_with_peer(bob.endpoint, d0)
        .await
        .expect("alice sync new record on d0");
    let d0_tick_after = alice
        .fabric
        .domain_activity_tick(d0)
        .expect("d0 tick after");
    assert!(
        d0_tick_after > d0_tick_before,
        "real newly admitted record MUST refresh LRU"
    );
    let hot1 = alice.fabric.hot_domains_snapshot().expect("hot1");
    assert_eq!(
        hot1,
        BTreeSet::from([personal, d0, shared_domains[3], shared_domains[4]])
    );
    assert!(
        !alice.fabric.active_gossip_domain_topics().contains(&d2),
        "evicted domain D2 MUST leave Gossip immediately"
    );

    // 2. ZERO LRU pollution on empty reconcile, AlreadyKnown PushRecords, or matching StateDigest!
    let d1_tick_before = alice.fabric.domain_activity_tick(d1).expect("d1 tick");
    let d2_tick_before = alice.fabric.domain_activity_tick(d2).expect("d2 tick");

    // (a) Empty reconcile on cold D1 and D2 (both peers have identical state).
    alice
        .fabric
        .sync_with_peer(bob.endpoint, d1)
        .await
        .expect("empty sync d1");
    alice
        .fabric
        .sync_with_peer(bob.endpoint, d2)
        .await
        .expect("empty sync d2");
    assert_eq!(
        alice.fabric.domain_activity_tick(d1),
        Some(d1_tick_before),
        "empty reconcile MUST NOT refresh LRU"
    );
    assert_eq!(
        alice.fabric.domain_activity_tick(d2),
        Some(d2_tick_before),
        "empty reconcile MUST NOT refresh LRU"
    );

    // (b) Explicit PushRecords of an ALREADY-KNOWN record on cold D1!
    let (known_d1_signed, _, _, _) = bob
        .local
        .get_record_async(d1, shared_genesis_recs[1])
        .await
        .expect("get d1 rec")
        .expect("present");
    let push_resp = send_raw_peer_rpc(
        &bob.local,
        alice.endpoint,
        PeerLinkReq::PushRecords {
            domain: d1,
            records: vec![known_d1_signed],
        },
    )
    .await;
    assert!(matches!(push_resp, PeerLinkResp::PushRecordsAck { .. }));
    assert_eq!(
        alice.fabric.domain_activity_tick(d1),
        Some(d1_tick_before),
        "AlreadyKnown PushRecords MUST NOT refresh LRU or evict active hot domains!"
    );
    assert_eq!(
        alice.fabric.hot_domains_snapshot().expect("hot unchanged"),
        hot1,
        "AlreadyKnown PushRecords MUST NOT perturb hot set"
    );

    // (c) Matching StateDigest on a hot domain MUST NOT bump its activity tick.
    let d3 = shared_domains[3];
    let d3_tick_before = alice.fabric.domain_activity_tick(d3).expect("d3 tick");
    bob.fabric
        .emit_state_digest(d3)
        .await
        .expect("bob emit matching digest");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        alice.fabric.domain_activity_tick(d3),
        Some(d3_tick_before),
        "matching StateDigest MUST NOT refresh LRU"
    );

    // 3. Signal #2: active `subscribe_ephemeral` pins D1 hot and prevents eviction while subscribed.
    alice
        .fabric
        .subscribe_ephemeral(d1, TopicScope::Object(shared_objects[1]))
        .await
        .expect("subscribe ephemeral on cold d1");
    assert!(
        alice.fabric.domain_activity_tick(d1).expect("d1 tick") > d1_tick_before,
        "subscribe_ephemeral MUST refresh LRU"
    );
    assert!(
        alice
            .fabric
            .hot_domains_snapshot()
            .expect("hot")
            .contains(&d1),
        "ephemeral-subscribed D1 MUST be promoted hot"
    );
    // Touch 3 OTHER domains (D2, D3, D4) -> D1 is oldest tick yet MUST remain hot while subscribed!
    alice.fabric.touch_domain_hot(d2).await.expect("touch d2");
    alice.fabric.touch_domain_hot(d3).await.expect("touch d3");
    alice
        .fabric
        .touch_domain_hot(shared_domains[4])
        .await
        .expect("touch d4");
    let hot_with_eph = alice.fabric.hot_domains_snapshot().expect("hot with eph");
    assert!(
        hot_with_eph.contains(&d1),
        "ephemeral-subscribed D1 MUST NOT be evicted while subscribed"
    );
    assert!(hot_with_eph.contains(&personal));
    assert_eq!(
        hot_with_eph.len(),
        4,
        "Personal + 1 ephemeral + 2 LRU slots = 4 hot domains"
    );

    // Unsubscribe ephemeral on D1 -> now D1 is eligible for eviction on subsequent touches!
    alice
        .fabric
        .unsubscribe_ephemeral(d1, TopicScope::Object(shared_objects[1]))
        .await
        .expect("unsubscribe ephemeral");
    let alice_dp: Arc<dyn FabricDataPlane> = Arc::clone(&alice.fabric) as Arc<dyn FabricDataPlane>;
    alice_dp
        .touch_domain_hot(d0)
        .await
        .expect("touch d0 via FabricDataPlane");
    let hot_after_unsub = alice
        .fabric
        .hot_domains_snapshot()
        .expect("hot after unsub");
    assert!(
        !hot_after_unsub.contains(&d1),
        "unsubscribed D1 MUST be evictable once over hot_domain_limit"
    );
    assert!(hot_after_unsub.contains(&d0));
    assert!(hot_after_unsub.contains(&personal));
}

#[tokio::test]
async fn persisted_domain_activity_recovery_and_storage_version_gate() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(303, 1_760_000_000_000));
    let alice_user = UserIdentity::from_seed([0x41; 32]);
    let mut alice = TestNode::boot_with_limit(
        &hub,
        alice_user,
        0x42,
        0x43,
        StorageClass::Durable,
        Arc::clone(&env),
        4,
    )
    .await;

    let personal = SpaceId::personal(alice.user.user_id()).default_domain();
    let _ = create_shared_domain(&alice, personal, BTreeMap::new()).await;

    let mut doms = Vec::new();
    for idx in 0u16..10 {
        let dom = domain_id(0xC1, idx);
        let _ = create_shared_domain(&alice, dom, BTreeMap::new()).await;
        doms.push(dom);
    }

    // Touch an exact non-contiguous set [D1, D4, D7, D9].
    let expected_top4 = [doms[1], doms[4], doms[7], doms[9]];
    for &dom in &expected_top4 {
        alice.fabric.touch_domain_hot(dom).await.expect("touch");
    }
    let expected_hot: BTreeSet<AccessDomainId> = std::iter::once(personal)
        .chain(expected_top4.into_iter())
        .collect();
    assert_eq!(
        alice.fabric.hot_domains_snapshot().expect("hot"),
        expected_hot
    );

    // Reboot preserves exact Top-4 + Personal from persisted DomainActivity bucket.
    alice.shutdown();
    let mut alice2 = alice
        .reboot_with_limit(&hub, StorageClass::Durable, Arc::clone(&env), 4)
        .await;
    assert_eq!(
        alice2
            .fabric
            .hot_domains_snapshot()
            .expect("hot post reboot"),
        expected_hot
    );
    assert_eq!(alice2.fabric.active_gossip_domain_topics(), expected_hot);

    // Forgetting a domain purges its DomainActivity row cleanly.
    alice2
        .fabric
        .forget_domain_tree(doms[1])
        .await
        .expect("forget doms[1]");
    assert!(alice2.fabric.domain_activity_tick(doms[1]).is_none());
    assert!(
        alice2
            .store
            .get(
                KvNamespace::Fabric(FABRIC_BUCKET_DOMAIN_ACTIVITY),
                doms[1].as_bytes(),
            )
            .await
            .expect("kv get")
            .is_none(),
        "forget_domain_tree MUST delete persisted DomainActivity row"
    );
    alice2.shutdown();

    // Storage version gate Rule 2: fresh store with missing `fabric_store_version` and ONLY a
    // `FabricBucket::DomainActivity` row MUST fail closed with `HalError::Corrupt`!
    let fresh_store = Arc::new(InMemoryRawStore::new());
    let fresh_local = LocalNode::open_store(
        hub.register_endpoint(EndpointId::from_bytes([0x49; 32])),
        Arc::clone(&fresh_store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([0x4A; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("open fresh local");
    fresh_store
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(FABRIC_BUCKET_DOMAIN_ACTIVITY),
            key: doms[0].as_bytes().to_vec(),
            value: Bytes::from(
                peer_fabric::DomainActivityEntryV1 {
                    last_active_tick: 7,
                }
                .to_canonical_bytes(),
            ),
        }])
        .await
        .expect("seed only DomainActivity without version");
    let missing_ver_err = match FabricNode::boot(Arc::clone(&fresh_local), PeerCaps::default())
        .await
    {
        Ok(_) => panic!("missing fabric_store_version with DomainActivity row MUST fail closed"),
        Err(e) => e,
    };
    assert!(
        matches!(
            missing_ver_err,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt, got {missing_ver_err:?}"
    );

    // Corrupt DomainActivity value row on boot MUST fail closed with `HalError::Corrupt`.
    let stamped_store = alice2.store.crash_and_recover();
    stamped_store
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(FABRIC_BUCKET_DOMAIN_ACTIVITY),
            key: doms[2].as_bytes().to_vec(),
            value: Bytes::from_static(b"corrupt-domain-activity-cbor"),
        }])
        .await
        .expect("inject corrupt value");
    let corrupt_local = LocalNode::boot_from_store(
        alice2.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0x4B; 32])),
        Arc::new(stamped_store.clone()),
        Arc::new(InMemoryKey::from_seed(alice2.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("local boot");
    let corrupt_val_err =
        match FabricNode::boot(Arc::clone(&corrupt_local), PeerCaps::default()).await {
            Ok(_) => panic!("corrupt DomainActivity value MUST fail closed"),
            Err(e) => e,
        };
    assert!(matches!(
        corrupt_val_err,
        FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
    ));

    // Corrupt DomainActivity key length row on boot MUST also fail closed with `HalError::Corrupt`.
    let bad_key_store = alice2.store.crash_and_recover();
    bad_key_store
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(FABRIC_BUCKET_DOMAIN_ACTIVITY),
            key: vec![0xEE; 16],
            value: Bytes::from(
                peer_fabric::DomainActivityEntryV1 {
                    last_active_tick: 9,
                }
                .to_canonical_bytes(),
            ),
        }])
        .await
        .expect("inject corrupt key length");
    let bad_key_local = LocalNode::boot_from_store(
        alice2.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0x4C; 32])),
        Arc::new(bad_key_store),
        Arc::new(InMemoryKey::from_seed(alice2.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("local boot");
    let corrupt_key_err =
        match FabricNode::boot(Arc::clone(&bad_key_local), PeerCaps::default()).await {
            Ok(_) => panic!("corrupt DomainActivity key length MUST fail closed"),
            Err(e) => e,
        };
    assert!(matches!(
        corrupt_key_err,
        FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
    ));
    let _ = (FABRIC_BUCKET_META, FABRIC_META_KEY_STORE_VERSION);
}

#[tokio::test]
async fn incremental_blind_sub_add_remove_zero_reconnect_and_auth_enforcement() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(404, 1_760_000_000_000));

    let custodian = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x91; 32]),
        0x92,
        0x93,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        32,
    )
    .await;
    let alice = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x51; 32]),
        0x52,
        0x53,
        StorageClass::Durable,
        Arc::clone(&env),
        2,
    )
    .await;
    let bob = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x61; 32]),
        0x62,
        0x63,
        StorageClass::Durable,
        Arc::clone(&env),
        32,
    )
    .await;
    exchange_user_controls(&[&alice, &bob]).await;

    // Mount 3 shared domains D1, D2, D3; sync Bob, then partition Alice & Bob so ALL subsequent
    // deliveries MUST flow strictly over the multiplexed BlindDrop::Subscribe stream!
    let d1 = domain_id(0xD1, 1);
    let d2 = domain_id(0xD1, 2);
    let d3 = domain_id(0xD1, 3);
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Editor);
    let (o1, g1) = create_shared_domain(&alice, d1, members.clone()).await;
    let (o2, g2) = create_shared_domain(&alice, d2, members.clone()).await;
    let (o3, g3) = create_shared_domain(&alice, d3, members).await;
    for dom in [d1, d2, d3] {
        bob.fabric
            .sync_with_peer(alice.endpoint, dom)
            .await
            .expect("bob initial sync");
    }
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    alice.fabric.touch_domain_hot(d1).await.expect("touch d1");
    alice.fabric.touch_domain_hot(d2).await.expect("touch d2");
    alice
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![DedicatedBlindNodeConfig {
                endpoint: custodian.endpoint,
                addrs: Vec::new(),
                token: None,
                label: Some("Dedicated Custodian".to_owned()),
            }],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    alice
        .fabric
        .touch_domain_hot(d2)
        .await
        .expect("reconcile initial hot sub");

    // Verify 1 live stream opened to custodian covering {D1, D2} (NOT D3).
    let streams_after_initial = hub.streams_opened_count(alice.endpoint, custodian.endpoint);
    assert_eq!(
        streams_after_initial, 1,
        "exactly 1 multiplexed BlindDrop::Subscribe stream should be open"
    );
    assert_eq!(
        custodian.fabric.custodian_total_subscriptions_registered(),
        1,
        "custodian must have registered exactly 1 live subscribe stream"
    );
    let subs0 = alice.fabric.subscribed_drop_buckets_snapshot().await;
    let d1_mb = domain_mailbox_keys(&alice, d1);
    let d2_mb = domain_mailbox_keys(&alice, d2);
    let d3_mb = domain_mailbox_keys(&alice, d3);
    let b0 = subs0.get(&custodian.endpoint).expect("sub0");
    assert!(b0.contains(&d1_mb.mailbox_id));
    assert!(b0.contains(&d2_mb.mailbox_id));
    assert!(!b0.contains(&d3_mb.mailbox_id));

    // Deposit a backlog record into cold D3 on custodian BEFORE promoting D3.
    let r3_backlog = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d3,
            object: o3,
            parents: BoundedCanonicalSet::singleton(g3).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"d3-backlog-msg".to_vec()).expect("p"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob append d3 backlog");
    let (r3_backlog_signed, _, _, _) = bob
        .local
        .get_record_async(d3, r3_backlog)
        .await
        .expect("get")
        .expect("present");
    assert!(matches!(
        bob.fabric
            .drop_put(
                custodian.endpoint,
                &d3_mb,
                DropEnvelopeV1::DomainRecord(r3_backlog_signed),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put d3 backlog"),
        DropPutDecision::Accepted { .. }
    ));

    // Promote D3 (evicting D1!) -> MUST use incremental AddBuckets/RemoveBuckets with ZERO reconnect!
    alice.fabric.touch_domain_hot(d3).await.expect("touch d3");
    assert_eq!(
        hub.streams_opened_count(alice.endpoint, custodian.endpoint),
        streams_after_initial,
        "promoting D3 and evicting D1 MUST NOT open a new BlindDrop stream (zero reconnect!)"
    );
    assert_eq!(
        custodian.fabric.custodian_total_subscriptions_registered(),
        1,
        "custodian MUST still have only the original 1 registered subscribe stream (zero reconnect!)"
    );
    let subs1 = alice.fabric.subscribed_drop_buckets_snapshot().await;
    let b1 = subs1.get(&custodian.endpoint).expect("sub1");
    assert!(!b1.contains(&d1_mb.mailbox_id), "D1 MUST be removed");
    assert!(b1.contains(&d2_mb.mailbox_id), "D2 MUST remain subscribed");
    assert!(b1.contains(&d3_mb.mailbox_id), "D3 MUST be added");

    // Newly added D3 MUST deliver its backlog item over the EXISTING stream!
    let got_backlog = wait_until(Duration::from_secs(2), || async {
        alice
            .local
            .has_record_async(d3, r3_backlog)
            .await
            .unwrap_or(false)
    })
    .await;
    assert!(
        got_backlog,
        "incremental AddBuckets MUST deliver D3 backlog"
    );

    // Live push to D3 & unchanged D2 MUST arrive; live push to removed D1 MUST NOT arrive!
    let r3_live = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d3,
            object: o3,
            parents: BoundedCanonicalSet::singleton(r3_backlog).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"d3-live-msg".to_vec()).expect("p"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob append d3 live");
    let (r3_live_signed, _, _, _) = bob
        .local
        .get_record_async(d3, r3_live)
        .await
        .expect("get")
        .expect("present");
    let _ = bob
        .fabric
        .drop_put(
            custodian.endpoint,
            &d3_mb,
            DropEnvelopeV1::DomainRecord(r3_live_signed),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put d3 live");

    let r2_live = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d2,
            object: o2,
            parents: BoundedCanonicalSet::singleton(g2).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"d2-live-msg".to_vec()).expect("p"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob append d2 live");
    let (r2_live_signed, _, _, _) = bob
        .local
        .get_record_async(d2, r2_live)
        .await
        .expect("get")
        .expect("present");
    let _ = bob
        .fabric
        .drop_put(
            custodian.endpoint,
            &d2_mb,
            DropEnvelopeV1::DomainRecord(r2_live_signed),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put d2 live");

    let r1_evicted = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d1,
            object: o1,
            parents: BoundedCanonicalSet::singleton(g1).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"d1-evicted-msg".to_vec()).expect("p"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob append d1 evicted");
    let (r1_evicted_signed, _, _, _) = bob
        .local
        .get_record_async(d1, r1_evicted)
        .await
        .expect("get")
        .expect("present");
    let _ = bob
        .fabric
        .drop_put(
            custodian.endpoint,
            &d1_mb,
            DropEnvelopeV1::DomainRecord(r1_evicted_signed),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put d1 evicted");

    let got_live = wait_until(Duration::from_secs(2), || async {
        alice
            .local
            .has_record_async(d3, r3_live)
            .await
            .unwrap_or(false)
            && alice
                .local
                .has_record_async(d2, r2_live)
                .await
                .unwrap_or(false)
    })
    .await;
    assert!(
        got_live,
        "live pushes to newly added D3 and unchanged D2 MUST arrive on existing stream"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !alice
            .local
            .has_record_async(d1, r1_evicted)
            .await
            .expect("has r1"),
        "removed bucket D1 MUST stop receiving pushes"
    );
    assert_eq!(
        hub.streams_opened_count(alice.endpoint, custodian.endpoint),
        streams_after_initial,
        "stream count MUST remain unchanged after incremental swap + live pushes"
    );

    // Adversarial test: forged AddBuckets signature on live stream MUST fail closed with
    // `DropStreamFrame::Unauthorized` and immediately close the stream!
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = bob
        .local
        .raw_net()
        .connect(custodian.endpoint, alpn)
        .await
        .expect("connect custodian");
    let stream = conn.open_bi().await.expect("open raw subscribe stream");
    stream
        .send_frame(Bytes::from(
            ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::Subscribe).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let ch_bytes = stream
        .recv_frame()
        .await
        .expect("recv challenge")
        .expect("some challenge");
    let challenge =
        BlindDropSubChallenge::from_canonical_bytes(&ch_bytes).expect("decode challenge");
    let valid_d1_auth = BlindMailboxSubAuth::sign(
        &d1_mb,
        custodian.endpoint,
        challenge.nonce,
        DropCursorState::Fresh,
    )
    .expect("sign");
    let init_req = BlindDropSubReq {
        subscriptions: vec![valid_d1_auth],
        credential: BlindAdmissionCredentialV1::Public,
    };
    stream
        .send_frame(Bytes::from(init_req.to_canonical_bytes()))
        .await
        .expect("send sub req");
    let hello_bytes = stream
        .recv_frame()
        .await
        .expect("recv hello")
        .expect("some hello");
    assert!(matches!(
        DropStreamFrame::from_canonical_bytes(&hello_bytes).expect("decode hello"),
        DropStreamFrame::Hello { .. }
    ));

    // Drain D1 backlog item(s) if queued before sending forged AddBuckets.
    let _ = tokio::time::timeout(Duration::from_millis(50), stream.recv_frame()).await;

    // Craft AddBuckets for D3 signed with WRONG challenge nonce -> MUST be rejected fail-closed!
    let mut wrong_nonce = challenge.nonce;
    wrong_nonce[0] ^= 0xFF;
    let forged_auth = BlindMailboxSubAuth::sign(
        &d3_mb,
        custodian.endpoint,
        wrong_nonce,
        DropCursorState::Fresh,
    )
    .expect("sign");
    let forged_ctrl = BlindDropSubControlFrame::AddBuckets {
        subscriptions: vec![DropSubscribeCursor {
            bucket: d3_mb.mailbox_id,
            cursor: DropCursorState::Fresh,
            delivery_mode: peer_fabric::DropSubDeliveryMode::Full,
            start_at_tail: false,
        }],
        auths: vec![forged_auth],
    };
    stream
        .send_frame(Bytes::from(forged_ctrl.to_canonical_bytes()))
        .await
        .expect("send forged AddBuckets");

    let mut saw_unauthorized = false;
    let mut stream_closed = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(2), stream.recv_frame()).await {
            Ok(Ok(Some(raw))) => {
                if let Ok(DropStreamFrame::Unauthorized) =
                    DropStreamFrame::from_canonical_bytes(&raw)
                {
                    saw_unauthorized = true;
                }
            }
            Ok(Ok(None)) | Ok(Err(_)) => {
                stream_closed = true;
                break;
            }
            Err(_) => break,
        }
    }
    assert!(
        saw_unauthorized,
        "forged AddBuckets MUST receive DropStreamFrame::Unauthorized"
    );
    assert!(
        stream_closed,
        "custodian MUST close stream fail-closed after forged AddBuckets"
    );
    stream.close().await;
    conn.close().await;
}

#[tokio::test]
async fn cold_domain_backoff_patrol_auto_promotion_dedicated_only_and_lock() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(505, 1_760_000_000_000));

    let public_custodian = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x81; 32]),
        0x82,
        0x83,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        32,
    )
    .await;
    let dedicated_custodian = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x85; 32]),
        0x86,
        0x87,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        32,
    )
    .await;
    let alice = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x71; 32]),
        0x72,
        0x73,
        StorageClass::Durable,
        Arc::clone(&env),
        2,
    )
    .await;
    let bob = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x75; 32]),
        0x76,
        0x77,
        StorageClass::Durable,
        Arc::clone(&env),
        32,
    )
    .await;
    exchange_user_controls(&[&alice, &bob]).await;
    alice.fabric.set_blind_anchors([public_custodian.endpoint]);

    let personal = SpaceId::personal(alice.user.user_id()).default_domain();
    let _ = create_shared_domain(&alice, personal, BTreeMap::new()).await;

    let d1 = domain_id(0xE1, 1);
    let d2 = domain_id(0xE1, 2);
    let d3 = domain_id(0xE1, 3);
    let d4 = domain_id(0xE1, 4);
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Editor);
    let (_o1, _g1) = create_shared_domain(&alice, d1, members.clone()).await;
    let (_o2, _g2) = create_shared_domain(&alice, d2, members.clone()).await;
    let (o3, g3) = create_shared_domain(&alice, d3, members.clone()).await;
    let (o4, g4) = create_shared_domain(&alice, d4, members).await;
    for dom in [d1, d2, d3, d4] {
        bob.fabric
            .sync_with_peer(alice.endpoint, dom)
            .await
            .expect("bob sync");
    }
    // Partition direct peer link between Alice and Bob so ALL cold patrol catchup MUST come
    // strictly from allowed BlindDrop custodians.
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    // Pin hot = {Personal, D1, D2}; cold = {D3, D4}.
    alice.fabric.touch_domain_hot(d1).await.expect("touch d1");
    alice.fabric.touch_domain_hot(d2).await.expect("touch d2");
    alice.fabric.run_drop_maintenance_tick().await;

    let d3_mb = domain_mailbox_keys(&alice, d3);
    let d4_mb = domain_mailbox_keys(&alice, d4);
    let subs0 = alice.fabric.subscribed_drop_buckets_snapshot().await;
    let pub_buckets = subs0
        .get(&public_custodian.endpoint)
        .expect("public custodian live sub");
    assert!(!pub_buckets.contains(&d3_mb.mailbox_id));
    assert!(!pub_buckets.contains(&d4_mb.mailbox_id));
    assert!(!alice.fabric.active_gossip_domain_topics().contains(&d3));
    assert!(!alice.fabric.active_gossip_domain_topics().contains(&d4));

    // Bob deposits an offline message to cold D3 on public_custodian; D4 stays empty.
    let r3_cold = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d3,
            object: o3,
            parents: BoundedCanonicalSet::singleton(g3).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"cold-wakeup-msg".to_vec()).expect("p"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob append cold d3");
    let (r3_cold_signed, _, _, _) = bob
        .local
        .get_record_async(d3, r3_cold)
        .await
        .expect("get")
        .expect("present");
    assert!(matches!(
        bob.fabric
            .drop_put(
                public_custodian.endpoint,
                &d3_mb,
                DropEnvelopeV1::DomainRecord(r3_cold_signed),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put cold d3"),
        DropPutDecision::Accepted { .. }
    ));

    // Before monotonic clock advances, no cold domain is due yet & Alice has NOT received r3_cold.
    let early_report = alice.fabric.run_cold_domain_patrol_tick().await;
    assert_eq!(early_report.checked, 0);
    assert!(
        !alice
            .local
            .has_record_async(d3, r3_cold)
            .await
            .expect("has")
    );

    let mut events_rx = alice.fabric.watch();
    let d4_tick_before = alice.fabric.domain_activity_tick(d4);

    // Advance monotonic clock by initial patrol interval (60s) and run patrol tick!
    env.advance_ms(COLD_PATROL_INITIAL_INTERVAL_MS);
    let report1 = alice.fabric.run_cold_domain_patrol_tick().await;
    assert_eq!(report1.checked, 2, "both cold domains D3 and D4 due at 60s");
    assert_eq!(report1.promoted, vec![d3], "only D3 had a new record");

    // Verify D3 admitted r3_cold, emitted RecordAccepted, auto-promoted to hot, evicted coldest D1!
    assert!(
        alice
            .local
            .has_record_async(d3, r3_cold)
            .await
            .expect("has r3"),
        "cold patrol MUST pull and admit r3_cold"
    );
    let mut saw_record_accepted_d3 = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(
            ev,
            FabricEvent::RecordAccepted {
                domain,
                record_id,
                ..
            } if domain == d3 && record_id == r3_cold
        ) {
            saw_record_accepted_d3 = true;
        }
    }
    assert!(
        saw_record_accepted_d3,
        "cold patrol admission MUST emit FabricEvent::RecordAccepted"
    );
    let hot_after = alice.fabric.hot_domains_snapshot().expect("hot after");
    assert_eq!(hot_after, BTreeSet::from([personal, d2, d3]));
    assert!(alice.fabric.active_gossip_domain_topics().contains(&d3));
    assert!(!alice.fabric.active_gossip_domain_topics().contains(&d1));
    let subs_after = alice.fabric.subscribed_drop_buckets_snapshot().await;
    let pub_buckets_after = subs_after
        .get(&public_custodian.endpoint)
        .expect("live sub after");
    assert!(pub_buckets_after.contains(&d3_mb.mailbox_id));
    assert!(!pub_buckets_after.contains(&domain_mailbox_keys(&alice, d1).mailbox_id));

    // Verify D4 (empty patrol) did NOT refresh LRU, stayed cold, and doubled backoff to 120s!
    assert_eq!(alice.fabric.domain_activity_tick(d4), d4_tick_before);
    assert_eq!(
        alice.fabric.cold_domain_patrol_interval_ms(d4),
        Some(COLD_PATROL_INITIAL_INTERVAL_MS * 2)
    );
    assert_eq!(
        alice.fabric.cold_domain_patrol_interval_ms(d1),
        Some(COLD_PATROL_INITIAL_INTERVAL_MS),
        "newly evicted D1 MUST start patrol backoff at initial 60s interval"
    );

    // Exercise exponential backoff on quiet D4 up to COLD_PATROL_MAX_INTERVAL_MS (900s):
    // 120s -> 240s -> 480s -> 900s -> 900s.
    for expected_after in [
        240_000u64,
        480_000,
        COLD_PATROL_MAX_INTERVAL_MS,
        COLD_PATROL_MAX_INTERVAL_MS,
    ] {
        let due = alice
            .fabric
            .cold_domain_patrol_next_due_ms(d4)
            .expect("d4 due");
        let now = env.monotonic_ms();
        if due > now {
            env.advance_ms(due - now);
        }
        let _ = alice.fabric.run_cold_domain_patrol_tick().await;
        assert_eq!(
            alice.fabric.cold_domain_patrol_interval_ms(d4),
            Some(expected_after)
        );
    }

    // NetworkChanged MUST reset cold patrol backoff back to initial 60s!
    alice
        .fabric
        .process_mesh_event(MeshEvent::NetworkChanged)
        .await
        .expect("process NetworkChanged");
    assert_eq!(
        alice.fabric.cold_domain_patrol_interval_ms(d4),
        Some(COLD_PATROL_INITIAL_INTERVAL_MS)
    );

    // Verify `dedicated_only == true` is strictly respected by cold patrol (zero public dials)!
    alice
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![DedicatedBlindNodeConfig {
                endpoint: dedicated_custodian.endpoint,
                addrs: Vec::new(),
                token: None,
                label: Some("Dedicated".to_owned()),
            }],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r4_public = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d4,
            object: o4,
            parents: BoundedCanonicalSet::singleton(g4).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"public-only-msg".to_vec()).expect("p"),
            ),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("bob append d4");
    let (r4_public_signed, _, _, _) = bob
        .local
        .get_record_async(d4, r4_public)
        .await
        .expect("get")
        .expect("present");
    let _ = bob
        .fabric
        .drop_put(
            public_custodian.endpoint,
            &d4_mb,
            DropEnvelopeV1::DomainRecord(r4_public_signed),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put d4 on public custodian");

    let public_streams_before = hub.streams_opened_count(alice.endpoint, public_custodian.endpoint);
    let dedicated_streams_before =
        hub.streams_opened_count(alice.endpoint, dedicated_custodian.endpoint);
    env.advance_ms(COLD_PATROL_INITIAL_INTERVAL_MS);
    let ded_report = alice.fabric.run_cold_domain_patrol_tick().await;
    assert!(ded_report.checked >= 1);
    assert_eq!(
        hub.streams_opened_count(alice.endpoint, public_custodian.endpoint),
        public_streams_before,
        "dedicated_only patrol MUST NOT open any stream to public custodian"
    );
    assert!(
        hub.streams_opened_count(alice.endpoint, dedicated_custodian.endpoint)
            > dedicated_streams_before,
        "dedicated_only patrol MUST only query configured dedicated custodian"
    );
    assert!(
        !alice
            .local
            .has_record_async(d4, r4_public)
            .await
            .expect("has r4"),
        "dedicated_only patrol MUST NOT pull from public custodian"
    );

    // Verify `lock()` is strictly respected by cold patrol (zero streams opened when locked)!
    alice.fabric.lock().await.expect("lock alice");
    let dedicated_streams_locked =
        hub.streams_opened_count(alice.endpoint, dedicated_custodian.endpoint);
    env.advance_ms(COLD_PATROL_MAX_INTERVAL_MS);
    let locked_report = alice.fabric.run_cold_domain_patrol_tick().await;
    assert_eq!(locked_report.checked, 0);
    assert!(locked_report.promoted.is_empty());
    assert_eq!(
        hub.streams_opened_count(alice.endpoint, dedicated_custodian.endpoint),
        dedicated_streams_locked,
        "locked node MUST NOT open any cold patrol streams"
    );
}

#[tokio::test]
async fn incremental_blind_sub_edge_cases_empty_close_cap_duplicate_off_and_token_revocation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(606, 1_760_000_000_000));
    let custodian = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x81; 32]),
        0x82,
        0x83,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        32,
    )
    .await;
    let client = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x84; 32]),
        0x85,
        0x86,
        StorageClass::Durable,
        Arc::clone(&env),
        32,
    )
    .await;
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");

    let make_mb = |idx: u16| -> BlindMailboxKeys {
        let mut s1 = [0u8; 32];
        let mut s2 = [0u8; 32];
        let mut s3 = [0u8; 32];
        s1[0..2].copy_from_slice(&idx.to_be_bytes());
        s2[0..2].copy_from_slice(&idx.wrapping_add(1000).to_be_bytes());
        s3[0..2].copy_from_slice(&idx.wrapping_add(2000).to_be_bytes());
        BlindMailboxKeys::from_seeds(s1, s2, s3)
    };

    let open_raw_sub = |initial_mbs: Vec<BlindMailboxKeys>| {
        let client_local = Arc::clone(&client.local);
        let cust_ep = custodian.endpoint;
        let alpn = alpn.clone();
        async move {
            let conn = client_local
                .raw_net()
                .connect(cust_ep, alpn)
                .await
                .expect("connect");
            let stream = conn.open_bi().await.expect("open bi");
            stream
                .send_frame(Bytes::from(
                    ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::Subscribe)
                        .to_canonical_bytes(),
                ))
                .await
                .expect("preamble");
            let chal_bytes = stream
                .recv_frame()
                .await
                .expect("recv chal")
                .expect("chal frame");
            let chal = BlindDropSubChallenge::from_canonical_bytes(&chal_bytes).expect("chal");
            let subs: Vec<BlindMailboxSubAuth> = initial_mbs
                .iter()
                .map(|mb| {
                    BlindMailboxSubAuth::sign(mb, cust_ep, chal.nonce, DropCursorState::Fresh)
                        .expect("sign")
                })
                .collect();
            stream
                .send_frame(Bytes::from(
                    BlindDropSubReq {
                        subscriptions: subs,
                        credential: BlindAdmissionCredentialV1::Public,
                    }
                    .to_canonical_bytes(),
                ))
                .await
                .expect("sub req");
            let hello_bytes = stream
                .recv_frame()
                .await
                .expect("recv hello")
                .expect("hello frame");
            assert!(matches!(
                DropStreamFrame::from_canonical_bytes(&hello_bytes).expect("decode hello"),
                DropStreamFrame::Hello { .. }
            ));
            (conn, stream, chal.nonce)
        }
    };

    let mb_a = make_mb(1);
    let mb_b = make_mb(2);

    // 1. RemoveBuckets draining subscribed_buckets to 0 MUST close the custodian stream cleanly!
    {
        let (conn, stream, _nonce) = open_raw_sub(vec![mb_a.clone(), mb_b.clone()]).await;
        let rm = BlindDropSubControlFrame::RemoveBuckets {
            buckets: vec![mb_a.mailbox_id, mb_b.mailbox_id],
        };
        stream
            .send_frame(Bytes::from(rm.to_canonical_bytes()))
            .await
            .expect("send remove all");
        let eof = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("stream must close promptly when drained to 0 buckets");
        assert!(
            matches!(eof, Ok(None) | Err(_)),
            "RemoveBuckets draining to 0 buckets MUST close custodian stream cleanly, got {eof:?}"
        );
        stream.close().await;
        conn.close().await;
    }

    // 2. AddBuckets with duplicate bucket IDs in the same frame MUST fail closed with Unauthorized!
    {
        let (conn, stream, nonce) = open_raw_sub(vec![mb_a.clone()]).await;
        let auth_b =
            BlindMailboxSubAuth::sign(&mb_b, custodian.endpoint, nonce, DropCursorState::Fresh)
                .expect("sign b");
        let dup_add = BlindDropSubControlFrame::AddBuckets {
            subscriptions: vec![
                DropSubscribeCursor {
                    bucket: mb_b.mailbox_id,
                    cursor: DropCursorState::Fresh,
                    delivery_mode: peer_fabric::DropSubDeliveryMode::Full,
                    start_at_tail: false,
                },
                DropSubscribeCursor {
                    bucket: mb_b.mailbox_id,
                    cursor: DropCursorState::Fresh,
                    delivery_mode: peer_fabric::DropSubDeliveryMode::Full,
                    start_at_tail: false,
                },
            ],
            auths: vec![auth_b, auth_b],
        };
        stream
            .send_frame(Bytes::from(dup_add.to_canonical_bytes()))
            .await
            .expect("send dup add");
        let reply = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("recv dup reject")
            .expect("recv ok")
            .expect("unauth frame");
        assert!(matches!(
            DropStreamFrame::from_canonical_bytes(&reply).expect("decode reply"),
            DropStreamFrame::Unauthorized
        ));
        let eof = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("close after dup reject");
        assert!(matches!(eof, Ok(None) | Err(_)));
        stream.close().await;
        conn.close().await;
    }

    // 3. AddBuckets exceeding MAX_DROP_BUCKETS_PER_STREAM (1 + 512 = 513 > 512) MUST fail closed!
    {
        let (conn, stream, nonce) = open_raw_sub(vec![mb_a.clone()]).await;
        let mut subscriptions = Vec::with_capacity(MAX_DROP_BUCKETS_PER_STREAM);
        let mut auths = Vec::with_capacity(MAX_DROP_BUCKETS_PER_STREAM);
        for i in 0..MAX_DROP_BUCKETS_PER_STREAM {
            let mb = make_mb(u16::try_from(100 + i).expect("idx"));
            subscriptions.push(DropSubscribeCursor {
                bucket: mb.mailbox_id,
                cursor: DropCursorState::Fresh,
                delivery_mode: peer_fabric::DropSubDeliveryMode::Full,
                start_at_tail: false,
            });
            auths.push(
                BlindMailboxSubAuth::sign(&mb, custodian.endpoint, nonce, DropCursorState::Fresh)
                    .expect("sign"),
            );
        }
        let over_cap = BlindDropSubControlFrame::AddBuckets {
            subscriptions,
            auths,
        };
        stream
            .send_frame(Bytes::from(over_cap.to_canonical_bytes()))
            .await
            .expect("send over cap add");
        let reply = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("recv cap reject")
            .expect("recv ok")
            .expect("unauth frame");
        assert!(matches!(
            DropStreamFrame::from_canonical_bytes(&reply).expect("decode reply"),
            DropStreamFrame::Unauthorized
        ));
        let eof = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("close after cap reject");
        assert!(matches!(eof, Ok(None) | Err(_)));
        stream.close().await;
        conn.close().await;
    }

    // 4. Mid-stream custodian switch to Off MUST close live stream and reject AddBuckets!
    {
        let (conn, stream, nonce) = open_raw_sub(vec![mb_a.clone()]).await;
        custodian
            .fabric
            .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
        let auth_b =
            BlindMailboxSubAuth::sign(&mb_b, custodian.endpoint, nonce, DropCursorState::Fresh)
                .expect("sign b");
        let add_b = BlindDropSubControlFrame::AddBuckets {
            subscriptions: vec![DropSubscribeCursor {
                bucket: mb_b.mailbox_id,
                cursor: DropCursorState::Fresh,
                delivery_mode: peer_fabric::DropSubDeliveryMode::Full,
                start_at_tail: false,
            }],
            auths: vec![auth_b],
        };
        let _ = stream
            .send_frame(Bytes::from(add_b.to_canonical_bytes()))
            .await;
        let next = tokio::time::timeout(Duration::from_secs(2), stream.recv_frame())
            .await
            .expect("stream must close or reject when custodian switches to Off");
        if let Ok(Some(raw)) = next {
            assert!(matches!(
                DropStreamFrame::from_canonical_bytes(&raw).expect("decode"),
                DropStreamFrame::Unauthorized
            ));
        }
        stream.close().await;
        conn.close().await;
    }

    // 5. Mid-stream caller AccessToken revocation under WhitelistOnly MUST terminate stream and
    //    reject incremental AddBuckets!
    custodian
        .fabric
        .apply_blind_custodian_policy(BlindCustodianPolicy {
            enabled: true,
            message_quota: DropQuotaPolicy::default(),
            file_chunk_quota: BlindChunkQuotaPolicy::default(),
            access_policy: BlindCustodianAccessPolicy::WhitelistOnly,
        });
    let issued = custodian
        .fabric
        .create_blind_access_token("Edge Client".to_owned(), Some(1024 * 1024))
        .await
        .expect("issue token");
    let dedicated =
        DedicatedBlindNodeConfig::from_connection_uri(&issued.connection_uri).expect("parse uri");

    let d1 = domain_id(0xF1, 1);
    let d2 = domain_id(0xF1, 2);
    let _ = create_shared_domain(&client, d1, BTreeMap::new()).await;
    let _ = create_shared_domain(&client, d2, BTreeMap::new()).await;
    client.fabric.set_hot_domain_limit(1);
    client.fabric.touch_domain_hot(d1).await.expect("touch d1");
    client
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![dedicated],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    client
        .fabric
        .touch_domain_hot(d1)
        .await
        .expect("reconcile token sub");
    let subs_before = client.fabric.subscribed_drop_buckets_snapshot().await;
    assert!(
        subs_before.contains_key(&custodian.endpoint),
        "valid access token MUST establish live BlindDrop::Subscribe stream"
    );

    assert!(
        custodian
            .fabric
            .revoke_blind_access_token(issued.info.token_id)
            .await
            .expect("revoke token")
    );
    // Live stream must terminate promptly and promoting d2 must NOT stay subscribed!
    let closed_after_revoke = wait_until(Duration::from_secs(2), || async {
        client
            .fabric
            .active_drop_subscription_snapshot()
            .await
            .is_empty()
    })
    .await;
    assert!(
        closed_after_revoke,
        "revoking caller AccessToken MUST terminate live BlindDrop::Subscribe stream immediately"
    );
    client.fabric.touch_domain_hot(d2).await.expect("touch d2");
    assert!(
        client
            .fabric
            .active_drop_subscription_snapshot()
            .await
            .is_empty(),
        "revoked AccessToken MUST NOT be able to re-subscribe or AddBuckets"
    );
}

#[tokio::test]
async fn cold_patrol_malicious_custodian_unsubscribed_watermarks_replay_and_item_cap() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(707, 1_760_000_000_000));
    let alice = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0x91; 32]),
        0x92,
        0x93,
        StorageClass::Durable,
        Arc::clone(&env),
        1,
    )
    .await;

    let d_hot = domain_id(0xF2, 1);
    let d_cold = domain_id(0xF2, 2);
    let _ = create_shared_domain(&alice, d_hot, BTreeMap::new()).await;
    let (_oc, gc) = create_shared_domain(&alice, d_cold, BTreeMap::new()).await;
    let (gc_signed, _, _, _) = alice
        .local
        .get_record_async(d_cold, gc)
        .await
        .expect("get gc")
        .expect("present");
    alice
        .fabric
        .touch_domain_hot(d_hot)
        .await
        .expect("pin d_hot");
    assert!(
        alice
            .fabric
            .cold_domains_snapshot()
            .expect("cold")
            .contains(&d_cold)
    );

    #[derive(Clone, Copy)]
    enum MaliciousMode {
        UnsubscribedWatermarkStall,
        DuplicateSeqReplay,
        ExcessiveItemFlood,
    }

    let wrong_keys = BlindMailboxKeys::from_seeds([0x41; 32], [0x42; 32], [0x43; 32]);
    let make_fake_envelope = |nonce_seed: u64| -> BlindCipherEnvelopeV1 {
        BlindCipherEnvelopeV1::seal(
            &wrong_keys,
            &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainRecord(
                gc_signed.clone(),
            ))),
            nonce_seed,
        )
        .expect("seal fake")
    };

    let d_cold_mb = domain_mailbox_keys(&alice, d_cold);

    for (tag, mode) in [
        (0xA1u8, MaliciousMode::UnsubscribedWatermarkStall),
        (0xA2u8, MaliciousMode::DuplicateSeqReplay),
        (0xA3u8, MaliciousMode::ExcessiveItemFlood),
    ] {
        let mal_ep = EndpointId::from_bytes([tag; 32]);
        let mal_net = hub.register_endpoint(mal_ep);
        let observed_items_sent = Arc::new(AtomicUsize::new(0));
        let sent_counter = Arc::clone(&observed_items_sent);
        let d_cold_mb_clone = d_cold_mb.clone();
        let fake_item_template = make_fake_envelope(u64::from(tag));

        let server_task = tokio::spawn(async move {
            while let Some(conn) = mal_net.accept_connection().await {
                let sent_counter = Arc::clone(&sent_counter);
                let d_cold_mb_clone = d_cold_mb_clone.clone();
                let fake_item_template = fake_item_template.clone();
                tokio::spawn(async move {
                    let Some(stream) = conn.accept_bi().await else {
                        return;
                    };
                    let Ok(Some(pre_bytes)) = stream.recv_frame().await else {
                        return;
                    };
                    if !matches!(
                        ConnectionPreambleV1::from_canonical_bytes(&pre_bytes),
                        Ok(ConnectionPreambleV1::BlindDrop(
                            BlindDropStreamKind::Subscribe
                        ))
                    ) {
                        return;
                    }
                    let chal = BlindDropSubChallenge { nonce: [tag; 32] };
                    if stream
                        .send_frame(Bytes::from(chal.to_canonical_bytes()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Ok(Some(req_bytes)) = stream.recv_frame().await else {
                        return;
                    };
                    let Ok(req) = BlindDropSubReq::from_canonical_bytes(&req_bytes) else {
                        return;
                    };
                    let subscribed_ids: Vec<DropBucketId> =
                        req.subscriptions.iter().map(|s| s.mailbox_id).collect();
                    let is_cold_pull = subscribed_ids.contains(&d_cold_mb_clone.mailbox_id);

                    if !is_cold_pull {
                        // Hot subscription probe: send empty Hello and hold quietly.
                        let hello = DropStreamFrame::Hello {
                            custodian_boot_epoch: NonZeroU64::MIN,
                            watermarks: subscribed_ids
                                .iter()
                                .map(|&b| DropBucketWatermark {
                                    bucket: b,
                                    range: DropBucketRange::Empty { latest_seq: 0 },
                                })
                                .collect(),
                        };
                        let _ = stream
                            .send_frame(Bytes::from(hello.to_canonical_bytes()))
                            .await;
                        let _ = stream.recv_frame().await;
                        return;
                    }

                    match mode {
                        MaliciousMode::UnsubscribedWatermarkStall => {
                            let mut watermarks: Vec<DropBucketWatermark> = subscribed_ids
                                .iter()
                                .map(|&b| DropBucketWatermark {
                                    bucket: b,
                                    range: DropBucketRange::Empty { latest_seq: 0 },
                                })
                                .collect();
                            // Inject forged UNSUBSCRIBED bucket claiming 999 pending items!
                            watermarks.push(DropBucketWatermark {
                                bucket: DropBucketId::from_bytes([0xFE; 32]),
                                range: DropBucketRange::Retained {
                                    min_available: NonZeroU64::MIN,
                                    latest: NonZeroU64::new(999).expect("nz"),
                                },
                            });
                            let hello = DropStreamFrame::Hello {
                                custodian_boot_epoch: NonZeroU64::MIN,
                                watermarks,
                            };
                            let _ = stream
                                .send_frame(Bytes::from(hello.to_canonical_bytes()))
                                .await;
                            // Intentionally stall until client closes stream (proves client did NOT
                            // wait on the forged unsubscribed watermark!).
                            let _ = stream.recv_frame().await;
                        }
                        MaliciousMode::DuplicateSeqReplay => {
                            let hello = DropStreamFrame::Hello {
                                custodian_boot_epoch: NonZeroU64::MIN,
                                watermarks: vec![DropBucketWatermark {
                                    bucket: d_cold_mb_clone.mailbox_id,
                                    range: DropBucketRange::Retained {
                                        min_available: NonZeroU64::MIN,
                                        latest: NonZeroU64::new(500).expect("nz"),
                                    },
                                }],
                            };
                            let _ = stream
                                .send_frame(Bytes::from(hello.to_canonical_bytes()))
                                .await;
                            // Send seq=1, then non-monotonic duplicate seq=1, then stall!
                            for _ in 0..2 {
                                let frame = DropStreamFrame::Item {
                                    bucket: d_cold_mb_clone.mailbox_id,
                                    seq: NonZeroU64::MIN,
                                    envelope: Box::new(fake_item_template.clone()),
                                };
                                if stream
                                    .send_frame(Bytes::from(frame.to_canonical_bytes()))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                sent_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            let _ = stream.recv_frame().await;
                        }
                        MaliciousMode::ExcessiveItemFlood => {
                            let hello = DropStreamFrame::Hello {
                                custodian_boot_epoch: NonZeroU64::MIN,
                                watermarks: vec![DropBucketWatermark {
                                    bucket: d_cold_mb_clone.mailbox_id,
                                    range: DropBucketRange::Retained {
                                        min_available: NonZeroU64::MIN,
                                        latest: NonZeroU64::new(1_000).expect("nz"),
                                    },
                                }],
                            };
                            let _ = stream
                                .send_frame(Bytes::from(hello.to_canonical_bytes()))
                                .await;
                            // Send exactly MAX_COLD_PATROL_ITEMS_PER_PULL monotonic fake items and
                            // then stall (proves client stopped strictly at 256 and did NOT wait
                            // for item #257!).
                            for seq_val in
                                1..=u64::try_from(MAX_COLD_PATROL_ITEMS_PER_PULL).expect("fits u64")
                            {
                                let frame = DropStreamFrame::Item {
                                    bucket: d_cold_mb_clone.mailbox_id,
                                    seq: NonZeroU64::new(seq_val).expect("nz"),
                                    envelope: Box::new(fake_item_template.clone()),
                                };
                                if stream
                                    .send_frame(Bytes::from(frame.to_canonical_bytes()))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                                sent_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            let _ = stream.recv_frame().await;
                        }
                    }
                });
            }
        });

        alice
            .fabric
            .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
                dedicated_nodes: vec![DedicatedBlindNodeConfig {
                    endpoint: mal_ep,
                    addrs: Vec::new(),
                    token: None,
                    label: Some("Malicious".to_owned()),
                }],
                dedicated_only: true,
                auto_blind_file_max_mb: 64,
            });
        // Reset cold patrol backoff so d_cold is due after advancing COLD_PATROL_INITIAL_INTERVAL_MS.
        alice
            .fabric
            .process_mesh_event(MeshEvent::NetworkChanged)
            .await
            .expect("reset patrol");
        env.advance_ms(COLD_PATROL_INITIAL_INTERVAL_MS);

        let started = Instant::now();
        let report = tokio::time::timeout(
            Duration::from_millis(1_200),
            alice.fabric.run_cold_domain_patrol_tick(),
        )
        .await
        .expect(
            "pull_blind_drop_once MUST terminate promptly without stalling on malicious custodian",
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1_200),
            "malicious custodian pull took too long: {elapsed:?}"
        );
        assert_eq!(report.checked, 1);
        assert!(report.promoted.is_empty());
        if matches!(mode, MaliciousMode::ExcessiveItemFlood) {
            assert_eq!(
                observed_items_sent.load(Ordering::Relaxed),
                MAX_COLD_PATROL_ITEMS_PER_PULL
            );
        }
        server_task.abort();
    }
}

#[tokio::test]
async fn drop_gap_fallback_sync_pending_dependency_cold_promotion_zero_deadlock() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(808, 1_760_000_000_000));
    let custodian = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0xA1; 32]),
        0xA2,
        0xA3,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        32,
    )
    .await;
    let alice = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0xA4; 32]),
        0xA5,
        0xA6,
        StorageClass::Durable,
        Arc::clone(&env),
        1,
    )
    .await;
    let bob = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0xA7; 32]),
        0xA8,
        0xA9,
        StorageClass::Durable,
        Arc::clone(&env),
        32,
    )
    .await;
    exchange_user_controls(&[&alice, &bob]).await;

    let d_hot = domain_id(0xF3, 1);
    let d_mid = domain_id(0xF3, 2);
    let d_cold = domain_id(0xF3, 3);
    let mut members = BTreeMap::new();
    members.insert(bob.user.user_id(), GrantableRole::Editor);
    let (_oh, _gh) = create_shared_domain(&alice, d_hot, members.clone()).await;
    let (om, gm) = create_shared_domain(&alice, d_mid, members.clone()).await;
    let (oc, gc) = create_shared_domain(&alice, d_cold, members).await;
    for dom in [d_hot, d_mid, d_cold] {
        bob.fabric
            .sync_with_peer(alice.endpoint, dom)
            .await
            .expect("bob sync");
    }
    hub.set_partition(alice.endpoint, bob.endpoint, true);

    alice
        .fabric
        .touch_domain_hot(d_cold)
        .await
        .expect("hot cold");
    alice
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![DedicatedBlindNodeConfig {
                endpoint: custodian.endpoint,
                addrs: Vec::new(),
                token: None,
                label: Some("Custodian".to_owned()),
            }],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    alice
        .fabric
        .touch_domain_hot(d_cold)
        .await
        .expect("sub d_cold");

    // 1. Bob creates causal chain gc -> r_c1 -> r_c2 in d_cold and drops ONLY r_c2 so Alice stages
    //    r_c2 as PendingDependency.
    let r_c1 = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d_cold,
            object: oc,
            parents: BoundedCanonicalSet::singleton(gc).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(InlinePayload::new(b"rc1".to_vec()).expect("p")),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("append rc1");
    let r_c2 = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d_cold,
            object: oc,
            parents: BoundedCanonicalSet::singleton(r_c1).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(InlinePayload::new(b"rc2".to_vec()).expect("p")),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("append rc2");
    let (r_c1_signed, _, _, _) = bob
        .local
        .get_record_async(d_cold, r_c1)
        .await
        .expect("get rc1")
        .expect("present");
    let (r_c2_signed, _, _, _) = bob
        .local
        .get_record_async(d_cold, r_c2)
        .await
        .expect("get rc2")
        .expect("present");
    let d_cold_mb = domain_mailbox_keys(&alice, d_cold);
    assert!(matches!(
        bob.fabric
            .drop_put(
                custodian.endpoint,
                &d_cold_mb,
                DropEnvelopeV1::DomainRecord(r_c2_signed),
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("put rc2"),
        DropPutDecision::Accepted { .. }
    ));
    let staged = wait_until(Duration::from_secs(2), || async {
        !alice.fabric.pending_drop_dependencies().is_empty()
    })
    .await;
    assert!(staged, "r_c2 MUST be staged in pending_drop_dependencies");

    // 2. Evict d_cold by promoting d_hot; seed r_c1 directly into LocalNode so r_c2 will unblock
    //    the next time `drain_pending_dependencies()` runs inside `sync_with_peer`.
    alice
        .fabric
        .touch_domain_hot(d_hot)
        .await
        .expect("touch d_hot");
    assert!(
        alice
            .fabric
            .cold_domains_snapshot()
            .expect("cold")
            .contains(&d_cold)
    );
    let _ = alice
        .local
        .admit_record_with_fabric_ops(
            r_c1_signed,
            node_substrate::AdmissionOrigin::Remote,
            Vec::new(),
        )
        .await
        .expect("seed rc1");

    // 3. Create a guaranteed sequence gap on d_mid (seq=1 expires before seq=2 -> min_available=2).
    let r_m1 = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d_mid,
            object: om,
            parents: BoundedCanonicalSet::singleton(gm).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(InlinePayload::new(b"rm1".to_vec()).expect("p")),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("append rm1");
    let r_m2 = bob
        .fabric
        .append_record(AppendRecordRequest {
            domain: d_mid,
            object: om,
            parents: BoundedCanonicalSet::singleton(r_m1).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(InlinePayload::new(b"rm2".to_vec()).expect("p")),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("append rm2");
    let (r_m1_signed, _, _, _) = bob
        .local
        .get_record_async(d_mid, r_m1)
        .await
        .expect("get rm1")
        .expect("present");
    let (r_m2_signed, _, _, _) = bob
        .local
        .get_record_async(d_mid, r_m2)
        .await
        .expect("get rm2")
        .expect("present");
    let d_mid_mb = domain_mailbox_keys(&alice, d_mid);
    assert!(matches!(
        bob.fabric
            .drop_put(
                custodian.endpoint,
                &d_mid_mb,
                DropEnvelopeV1::DomainRecord(r_m1_signed),
                DropTtlMs::new(1_000).expect("ttl"),
            )
            .await
            .expect("put rm1"),
        DropPutDecision::Accepted { .. }
    ));
    assert!(matches!(
        bob.fabric
            .drop_put(
                custodian.endpoint,
                &d_mid_mb,
                DropEnvelopeV1::DomainRecord(r_m2_signed),
                DropTtlMs::new(60_000).expect("ttl"),
            )
            .await
            .expect("put rm2"),
        DropPutDecision::Accepted { .. }
    ));
    env.advance_ms(2_000);
    assert_eq!(
        custodian
            .fabric
            .sweep_expired_drop_items()
            .await
            .expect("sweep rm1"),
        1
    );

    // 4. Reconnect Alice <-> Bob and trigger incremental AddBuckets(d_mid) on the LIVE stream ->
    //    mid-stream Hello triggers DropGapDetected -> sync_with_peer(bob, d_mid) ->
    //    drain_pending_dependencies() -> unblocks r_c2 -> promotes d_cold with ZERO deadlock!
    hub.set_partition(alice.endpoint, bob.endpoint, false);
    alice.fabric.add_peer(bob.endpoint);
    let mut events_rx = alice.fabric.watch();

    tokio::time::timeout(Duration::from_secs(5), alice.fabric.touch_domain_hot(d_mid))
        .await
        .expect("touch_domain_hot(d_mid) MUST NOT deadlock")
        .expect("touch d_mid");

    let promoted = wait_until(Duration::from_secs(5), || async {
        alice
            .local
            .has_record_async(d_cold, r_c2)
            .await
            .unwrap_or(false)
            && alice
                .fabric
                .hot_domains_snapshot()
                .ok()
                .is_some_and(|h| h.contains(&d_cold))
            && alice
                .fabric
                .subscribed_drop_buckets_snapshot()
                .await
                .get(&custodian.endpoint)
                .is_some_and(|b| b.contains(&d_cold_mb.mailbox_id))
    })
    .await;
    assert!(
        promoted,
        "DropGapDetected -> fallback Sync -> drain_pending_dependencies MUST promote d_cold and update live stream without deadlocking"
    );

    let mut saw_gap = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(ev, FabricEvent::DropGapDetected { bucket, .. } if bucket == d_mid_mb.mailbox_id)
        {
            saw_gap = true;
        }
    }
    assert!(saw_gap, "expected DropGapDetected on d_mid");

    // Verify `drop_reconcile_gate` is completely unpinned after the gap-triggered promotion!
    tokio::time::timeout(Duration::from_secs(5), alice.fabric.touch_domain_hot(d_hot))
        .await
        .expect("subsequent touch_domain_hot MUST NOT deadlock on drop_reconcile_gate")
        .expect("re-touch d_hot");
}

#[tokio::test]
async fn forget_domain_tree_purges_activity_refills_hot_slot_and_updates_live_stream_zero_reconnect()
 {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(909, 1_760_000_000_000));
    let custodian = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0xB1; 32]),
        0xB2,
        0xB3,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        32,
    )
    .await;
    let mut alice = TestNode::boot_with_limit(
        &hub,
        UserIdentity::from_seed([0xB4; 32]),
        0xB5,
        0xB6,
        StorageClass::Durable,
        Arc::clone(&env),
        2,
    )
    .await;

    let personal = SpaceId::personal(alice.user.user_id()).default_domain();
    let _ = create_shared_domain(&alice, personal, BTreeMap::new()).await;
    let d1 = domain_id(0xF4, 1);
    let d2 = domain_id(0xF4, 2);
    let d3 = domain_id(0xF4, 3);
    let _ = create_shared_domain(&alice, d1, BTreeMap::new()).await;
    let _ = create_shared_domain(&alice, d2, BTreeMap::new()).await;
    let _ = create_shared_domain(&alice, d3, BTreeMap::new()).await;
    // Pin hot = {Personal, d1, d2}, cold = {d3}.
    alice.fabric.touch_domain_hot(d1).await.expect("touch d1");
    alice.fabric.touch_domain_hot(d2).await.expect("touch d2");
    alice
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![DedicatedBlindNodeConfig {
                endpoint: custodian.endpoint,
                addrs: Vec::new(),
                token: None,
                label: Some("Custodian".to_owned()),
            }],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    alice.fabric.touch_domain_hot(d2).await.expect("open sub");

    let d1_mb = domain_mailbox_keys(&alice, d1);
    let d2_mb = domain_mailbox_keys(&alice, d2);
    let d3_mb = domain_mailbox_keys(&alice, d3);
    assert_eq!(
        hub.streams_opened_count(alice.endpoint, custodian.endpoint),
        1
    );
    assert_eq!(
        custodian.fabric.custodian_total_subscriptions_registered(),
        1
    );

    // Forget hot domain d1 -> purges DomainActivity, leaves Gossip, refills slot with cold d3,
    // and updates live BlindDrop stream incrementally with ZERO reconnect!
    alice
        .fabric
        .forget_domain_tree(d1)
        .await
        .expect("forget d1");

    assert_eq!(alice.fabric.domain_activity_tick(d1), None);
    let hot_after = alice.fabric.hot_domains_snapshot().expect("hot after");
    assert_eq!(hot_after, BTreeSet::from([personal, d2, d3]));
    assert_eq!(alice.fabric.active_gossip_domain_topics(), hot_after);
    assert_eq!(
        hub.streams_opened_count(alice.endpoint, custodian.endpoint),
        1,
        "forget_domain_tree MUST update live BlindDrop stream incrementally with ZERO reconnect"
    );
    assert_eq!(
        custodian.fabric.custodian_total_subscriptions_registered(),
        1
    );
    let subs_after = alice.fabric.subscribed_drop_buckets_snapshot().await;
    let buckets_after = subs_after.get(&custodian.endpoint).expect("sub after");
    assert!(!buckets_after.contains(&d1_mb.mailbox_id));
    assert!(buckets_after.contains(&d2_mb.mailbox_id));
    assert!(buckets_after.contains(&d3_mb.mailbox_id));

    // Reboot confirms d1's DomainActivity row was durably purged.
    alice.shutdown();
    let alice2 = alice
        .reboot_with_limit(&hub, StorageClass::Durable, Arc::clone(&env), 2)
        .await;
    assert_eq!(alice2.fabric.domain_activity_tick(d1), None);
    assert_eq!(
        alice2
            .fabric
            .hot_domains_snapshot()
            .expect("hot after reboot"),
        BTreeSet::from([personal, d2, d3])
    );
}
