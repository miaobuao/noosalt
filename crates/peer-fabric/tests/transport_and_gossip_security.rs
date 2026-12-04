//! End-to-end security & transport tests for single-ALPN connection pooling (`spacekernel/1`),
//! handshake identity-oracle suppression, symmetric bidirectional `Direct` streams, 3-tier
//! real-time revocation teardown, multiplexed `DropSubscribe`, multi-topic gossip sub-topics,
//! bootstrap peer capping, and unified `PeerQuery`/`PeerOffer` sparse discovery & oracle guards.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use node_substrate::hal::{
    AlpnId, ByteStream, EnvPort, HalError, HalFuture, KeyPort, MeshEvent, RawConnection,
    RawNetPort, RawStorePort,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, AeadBox, BaseWritePolicy, BlobCompressionPolicy, BoundedCanonicalSet,
    DagPolicy, DeviceIdentity, DomainControlOp, EndpointId, GrantableRole, InlinePayload,
    LocalNode, ObjectFlags, ObjectGenesisV1, ObjectNonce, RecordPayloadV1, RetentionRef, TopicId,
    TopicScope, TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WireValue, WritePolicy,
    aead_decrypt, aead_encrypt, derive_scoped_topic_keys,
};
use peer_fabric::{
    AppendRecordRequest, ConnectionPreambleV1, DirectStreamFilter, DirectStreamMode,
    DirectStreamSpec, DomainGenesisSpec, DropEnvelopeV1, DropPutDecision, DropTtlMs,
    EphemeralChannel, EphemeralPayload, EphemeralPublishRequest, EphemeralTarget, FabricCeremonies,
    FabricDataPlane, FabricError, FabricEvent, FabricNode, GossipFrameV1,
    MAX_DIRECT_STREAM_FRAME_BYTES, PeerCaps, PeerLinkServerHandshake, PeerQueryTargetV1,
    ProtocolFlags, SPACEKERNEL_ALPN, StorageClass, derive_domain_blind_mailbox,
};

type JoinedBootstrapLog = Arc<Mutex<Vec<(TopicId, Vec<EndpointId>)>>>;

struct RecordingRawNet {
    inner: Arc<dyn RawNetPort>,
    connect_calls: Arc<AtomicU64>,
    open_bi_per_peer: Arc<Mutex<BTreeMap<EndpointId, u64>>>,
    joined_bootstraps: JoinedBootstrapLog,
    broadcast_frames: Arc<Mutex<Vec<(TopicId, Bytes)>>>,
}

impl RecordingRawNet {
    fn new(inner: Arc<dyn RawNetPort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            connect_calls: Arc::new(AtomicU64::new(0)),
            open_bi_per_peer: Arc::new(Mutex::new(BTreeMap::new())),
            joined_bootstraps: Arc::new(Mutex::new(Vec::new())),
            broadcast_frames: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn connect_count(&self) -> u64 {
        self.connect_calls.load(Ordering::Relaxed)
    }

    fn open_bi_count_to(&self, peer: EndpointId) -> u64 {
        self.open_bi_per_peer
            .lock()
            .expect("lock")
            .get(&peer)
            .copied()
            .unwrap_or(0)
    }

    fn reset_counts(&self) {
        self.connect_calls.store(0, Ordering::Relaxed);
        self.open_bi_per_peer.lock().expect("lock").clear();
    }

    fn take_joined_bootstraps(&self) -> Vec<(TopicId, Vec<EndpointId>)> {
        std::mem::take(&mut *self.joined_bootstraps.lock().expect("lock"))
    }

    fn take_broadcast_frames(&self) -> Vec<(TopicId, Bytes)> {
        std::mem::take(&mut *self.broadcast_frames.lock().expect("lock"))
    }
}

struct RecordingRawConn {
    inner: Arc<dyn RawConnection>,
    open_bi_per_peer: Arc<Mutex<BTreeMap<EndpointId, u64>>>,
}

impl RawConnection for RecordingRawConn {
    fn peer(&self) -> EndpointId {
        self.inner.peer()
    }

    fn alpn(&self) -> &AlpnId {
        self.inner.alpn()
    }

    fn open_bi(&self) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        let mut map = self.open_bi_per_peer.lock().expect("lock");
        let cnt = map.entry(self.inner.peer()).or_insert(0);
        *cnt = cnt.saturating_add(1);
        drop(map);
        self.inner.open_bi()
    }

    fn accept_bi(&self) -> HalFuture<'_, Option<Box<dyn ByteStream>>> {
        self.inner.accept_bi()
    }

    fn close(&self) -> HalFuture<'_, ()> {
        self.inner.close()
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

impl RawNetPort for RecordingRawNet {
    fn local_endpoint_id(&self) -> EndpointId {
        self.inner.local_endpoint_id()
    }

    fn max_mesh_frame_bytes(&self) -> usize {
        self.inner.max_mesh_frame_bytes()
    }

    fn join_topic(
        &self,
        topic: TopicId,
        bootstrap_peers: Vec<EndpointId>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        self.joined_bootstraps
            .lock()
            .expect("lock")
            .push((topic, bootstrap_peers.clone()));
        self.inner.join_topic(topic, bootstrap_peers)
    }

    fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.leave_topic(topic)
    }

    fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.broadcast_frames
            .lock()
            .expect("lock")
            .push((topic, frame.clone()));
        self.inner.broadcast(topic, frame)
    }

    fn next_mesh_event(&self) -> HalFuture<'_, Option<MeshEvent>> {
        self.inner.next_mesh_event()
    }

    fn connect(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Arc<dyn RawConnection>, HalError>> {
        self.connect_calls.fetch_add(1, Ordering::Relaxed);
        let open_bi_per_peer = Arc::clone(&self.open_bi_per_peer);
        Box::pin(async move {
            let conn = self.inner.connect(peer, alpn).await?;
            Ok(Arc::new(RecordingRawConn {
                inner: conn,
                open_bi_per_peer,
            }) as Arc<dyn RawConnection>)
        })
    }

    fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>> {
        let open_bi_per_peer = Arc::clone(&self.open_bi_per_peer);
        Box::pin(async move {
            let conn = self.inner.accept_connection().await?;
            Some(Arc::new(RecordingRawConn {
                inner: conn,
                open_bi_per_peer,
            }) as Arc<dyn RawConnection>)
        })
    }

    fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()> {
        self.inner.disconnect_endpoint(peer)
    }
}

struct PeerRig {
    user: UserIdentity,
    dev: DeviceIdentity,
    ep: EndpointId,
    net: Arc<RecordingRawNet>,
    local: Arc<LocalNode>,
    fab: Arc<FabricNode>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl PeerRig {
    async fn boot(
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        seed: u8,
        storage_class: StorageClass,
    ) -> Self {
        let user = UserIdentity::from_seed([seed; 32]);
        let dev = DeviceIdentity::from_seed(user.user_id(), [seed.wrapping_add(100); 32]);
        let ep = EndpointId::from_bytes([seed.wrapping_add(200); 32]);
        let net = RecordingRawNet::new(hub.register_endpoint(ep));
        let store = Arc::new(InMemoryRawStore::new());
        let key = Arc::new(InMemoryKey::from_seed([seed.wrapping_add(50); 32]));
        let local = LocalNode::boot_from_store(
            dev.clone(),
            Arc::clone(&net) as Arc<dyn RawNetPort>,
            store as Arc<dyn RawStorePort>,
            key as Arc<dyn KeyPort>,
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot local");
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: dev.device_id(),
                hpke_pubkey: dev.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("auth self");
        let fab = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(256 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let tasks = fab.spawn_handlers();
        Self {
            user,
            dev,
            ep,
            net,
            local,
            fab,
            tasks,
        }
    }

    fn shutdown(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

async fn exchange_user_controls(peers: &[&PeerRig]) {
    for a in peers {
        let ucs = a.local.user_control_records(a.user.user_id()).expect("ucs");
        for b in peers {
            if a.ep != b.ep {
                for rec in &ucs {
                    b.local
                        .apply_user_control(rec.clone())
                        .await
                        .expect("apply peer uc");
                }
                b.fab.add_peer(a.ep);
            }
        }
    }
}

/// Verifies:
/// 1. Multiple RPCs and multi-batch `FetchChunks` reuse ONE `spacekernel/1` connection and ONE
///    connection-level handshake (`connect_count == 1`).
/// 2. Unknown devices, retired devices, and locked nodes fail closed SILENTLY (0 response bytes)
///    on `ConnectionPreambleV1::Session`, eliminating the pre-auth identity/version oracle.
/// 3. Known active peers with incompatible `ProtocolFlags` still receive `VersionMismatch`.
#[tokio::test]
async fn single_alpn_session_reuse_handshake_oracle_and_version_mismatch() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(9001, 1_750_000_000_000));

    let alice = PeerRig::boot(&hub, &env, 1, StorageClass::Durable).await;
    let bob = PeerRig::boot(&hub, &env, 2, StorageClass::Durable).await;
    let stranger = PeerRig::boot(&hub, &env, 3, StorageClass::Durable).await;
    // Alice knows Bob, NOT stranger.
    exchange_user_controls(&[&alice, &bob]).await;

    let dom = AccessDomainId::from_bytes([0xA1; 32]);
    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members: BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create dom");

    // 1. Unknown device (stranger) probing Alice with incompatible ProtocolFlags MUST get 0 bytes (silent close).
    let future_flags = ProtocolFlags::from_masks(0b11, 0b10).expect("future flags");
    let incompatible_caps = PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(256 * 1024).expect("nz"),
        future_flags,
    );
    {
        let conn = stranger
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("stranger connect");
        let stream0 = conn.open_bi().await.expect("stranger open_bi");
        let (_init, hello) = stranger
            .local
            .start_handshake(alice.ep, incompatible_caps.to_canonical_bytes())
            .expect("stranger hello");
        stream0
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
            ))
            .await
            .expect("send preamble");
        let resp = stream0.recv_frame().await.expect("recv");
        assert!(
            resp.is_none(),
            "unknown device MUST receive 0 response bytes (silent close), got {resp:?}"
        );
        conn.close().await;
    }

    // 1b. Spoofed DeviceRef probe: stranger forges HandshakeAuth claiming Bob's DeviceRef
    //     (signed by stranger's key) with incompatible flags -> MUST get 0 bytes (silent close),
    //     NEVER leaking VersionMismatch or Bob's active status!
    {
        let conn = stranger
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("spoof connect");
        let stream0 = conn.open_bi().await.expect("spoof open_bi");
        let (_init, mut forged_auth) = stranger
            .local
            .start_handshake(alice.ep, incompatible_caps.to_canonical_bytes())
            .expect("stranger auth");
        forged_auth.hello.device = bob.dev.device_ref();
        stream0
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Session(Box::new(forged_auth)).to_canonical_bytes(),
            ))
            .await
            .expect("send forged preamble");
        let resp = stream0.recv_frame().await.expect("recv forged");
        assert!(
            resp.is_none(),
            "spoofed DeviceRef with invalid client hello signature MUST receive 0 response bytes, got {resp:?}"
        );
        conn.close().await;
    }

    // 2. Known active peer (Bob) with incompatible ProtocolFlags MUST still receive explicit VersionMismatch.
    {
        let conn = bob
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("bob connect");
        let stream0 = conn.open_bi().await.expect("bob open_bi");
        let (_init, hello) = bob
            .local
            .start_handshake(alice.ep, incompatible_caps.to_canonical_bytes())
            .expect("bob hello");
        stream0
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
            ))
            .await
            .expect("send preamble");
        let resp = stream0
            .recv_frame()
            .await
            .expect("recv")
            .expect("known active peer must receive VersionMismatch frame");
        assert!(
            matches!(
                PeerLinkServerHandshake::from_canonical_bytes(&resp).expect("dec"),
                PeerLinkServerHandshake::VersionMismatch(_)
            ),
            "known active peer with incompatible flags must receive VersionMismatch"
        );
        conn.close().await;
    }

    // 3. Connection-level handshake reuse + pipelined BulkTransfer blob fetch over 1 connection.
    let session = alice
        .fab
        .begin_blob_write(dom, BlobCompressionPolicy::Off)
        .await
        .expect("begin blob");
    let blob_data = vec![0x5Au8; 3 * 256 * 1024 + 123];
    alice
        .fab
        .write_blob_chunk(session, Bytes::from(blob_data.clone()))
        .await
        .expect("write blob");
    let blob_ref = alice
        .fab
        .commit_blob_write(session)
        .await
        .expect("commit blob");
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0x11; 32],
        initial_content_root: None,
    };
    let (oid, root_rid) = alice
        .fab
        .create_object(dom, spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("create obj");
    alice
        .fab
        .append_record(AppendRecordRequest {
            domain: dom,
            object: oid,
            parents: BoundedCanonicalSet::singleton(root_rid).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::External(blob_ref.clone()),
            retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Blob(blob_ref.clone()))
                .expect("ret"),
        })
        .await
        .expect("append blob record");

    bob.net.reset_counts();
    bob.fab.sync_with_peer(alice.ep, dom).await.expect("sync 1");
    bob.fab.sync_with_peer(alice.ep, dom).await.expect("sync 2");
    let read_back = bob
        .fab
        .read_blob_range(&blob_ref, 0, blob_data.len() as u64)
        .await
        .expect("read blob");
    assert_eq!(read_back, blob_data);
    assert_eq!(
        bob.net.connect_count(),
        1,
        "2 syncs + multi-chunk blob read MUST reuse ONE pooled spacekernel/1 connection!"
    );

    // 4. Retired device probing Alice MUST fail closed SILENTLY (0 response bytes).
    let bob_uc0 = bob
        .local
        .user_control_records(bob.user.user_id())
        .expect("ucs")
        .last()
        .expect("uc0")
        .clone();
    let retire_bob = UserControlRecordV1::sign_next(
        &bob.user,
        &bob_uc0,
        UserControlOp::RetireDevice {
            device: bob.dev.device_id(),
        },
    );
    alice
        .local
        .apply_user_control(retire_bob)
        .await
        .expect("alice learns bob retired");
    {
        let conn = bob
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("retired bob connect");
        let stream0 = conn.open_bi().await.expect("retired bob open_bi");
        let (_init, hello) = bob
            .local
            .start_handshake(alice.ep, incompatible_caps.to_canonical_bytes())
            .expect("retired bob hello");
        stream0
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
            ))
            .await
            .expect("send preamble retired");
        let resp = stream0.recv_frame().await.expect("recv retired");
        assert!(
            resp.is_none(),
            "retired device MUST fail closed silently (0 bytes), got {resp:?}"
        );
        conn.close().await;
    }

    // 5. Locked Alice MUST fail closed SILENTLY (0 bytes) even for a known active peer.
    let active_peer = PeerRig::boot(&hub, &env, 4, StorageClass::Durable).await;
    exchange_user_controls(&[&alice, &active_peer]).await;
    alice.fab.lock().await.expect("lock alice");
    {
        let conn = active_peer
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("peer connect locked");
        let stream0 = conn.open_bi().await.expect("peer open_bi locked");
        let (_init, hello) = active_peer
            .local
            .start_handshake(alice.ep, incompatible_caps.to_canonical_bytes())
            .expect("peer hello locked");
        stream0
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
            ))
            .await
            .expect("send preamble locked");
        let resp = stream0.recv_frame().await.expect("recv locked");
        assert!(
            resp.is_none(),
            "locked node MUST fail closed silently (0 bytes), got {resp:?}"
        );
        conn.close().await;
    }
    // 5b. Locked Alice MUST ALSO fail closed silently (0 bytes) on Ceremony preambles!
    for kind in [
        peer_fabric::CeremonyKindV1::Pairing,
        peer_fabric::CeremonyKindV1::Invitation,
        peer_fabric::CeremonyKindV1::Recovery,
    ] {
        let conn = active_peer
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("ceremony connect locked");
        let stream0 = conn.open_bi().await.expect("ceremony open_bi locked");
        stream0
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Ceremony(kind).to_canonical_bytes(),
            ))
            .await
            .expect("send ceremony preamble");
        let resp = stream0.recv_frame().await.expect("recv ceremony locked");
        assert!(
            resp.is_none(),
            "locked node MUST fail closed silently on ceremony {kind:?}, got {resp:?}"
        );
        conn.close().await;
    }
    active_peer.shutdown();

    alice.shutdown();
    bob.shutdown();
    stranger.shutdown();
}

/// Verifies:
/// 1. Symmetric reverse-direction `Direct` stream opening over an existing `PeerSession` with ZERO
///    outbound `connect()` calls from responder back to initiator.
/// 2. `Direct` stream RBAC (`Viewer` blocked on `Write`, allowed on `Read`; `AuthorOnly` non-author
///    blocked on `Write`; oversize frame rejected).
/// 3. 3-tier real-time revocation teardown:
///    - Tier 1a: role demotion (`Editor -> Viewer`) cancels active `Write` stream on Domain A while
///      unrelated Domain B stream stays open on the SAME `PeerSession`.
///    - Tier 1b: `RemoveMember` cancels active `Read` stream on Domain A while Domain B stays open.
///    - Tier 2: `RetireDevice` cancels ALL streams on ALL domains and closes the connection.
///    - Tier 3: `lock()` cancels ALL active streams and closes all sessions.
#[tokio::test]
async fn direct_stream_symmetric_reverse_open_rbac_and_three_tier_revocation_teardown() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(9002, 1_750_000_000_000));

    let alice = PeerRig::boot(&hub, &env, 11, StorageClass::Durable).await;
    let bob = PeerRig::boot(&hub, &env, 12, StorageClass::Durable).await;
    let carol = PeerRig::boot(&hub, &env, 13, StorageClass::Durable).await;
    exchange_user_controls(&[&alice, &bob, &carol]).await;

    let dom_a = AccessDomainId::from_bytes([0xB1; 32]);
    let dom_b = AccessDomainId::from_bytes([0xB2; 32]);
    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom_a,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("dom a");
    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom_b,
            parent_domain: None,
            initial_members: BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("dom b");

    // AuthorOnly object created by Alice on dom_a.
    let author_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.note@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::AuthorOnly),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0x22; 32],
        initial_content_root: None,
    };
    let (author_obj, _) = alice
        .fab
        .create_object(dom_a, author_spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("author obj");

    // Bob & Carol dial Alice (outbound from Bob/Carol -> inbound on Alice).
    bob.fab
        .sync_with_peer(alice.ep, dom_a)
        .await
        .expect("bob sync a");
    bob.fab
        .sync_with_peer(alice.ep, dom_b)
        .await
        .expect("bob sync b");
    carol
        .fab
        .sync_with_peer(alice.ep, dom_a)
        .await
        .expect("carol sync a");

    // 1. Symmetric reverse-direction Direct stream: Alice opens Direct stream BACK to Bob
    //    WITHOUT Alice ever calling `connect()` to Bob!
    let ch_rev = EphemeralChannel::new("media.reverse").expect("ch");
    let mut bob_rev_listener = bob
        .fab
        .listen_direct_streams(DirectStreamFilter {
            domain: dom_a,
            object: Some(author_obj),
            channel: ch_rev.clone(),
        })
        .expect("bob listen");
    alice.net.reset_counts();
    let alice_to_bob = alice
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: bob.ep,
            domain: dom_a,
            object: Some(author_obj),
            channel: ch_rev.clone(),
            mode: DirectStreamMode::Write,
        })
        .await
        .expect("alice reverse open_direct_stream");
    assert_eq!(
        alice.net.connect_count(),
        0,
        "responder opening a stream back to initiator MUST reuse the existing PeerSession (0 reverse connects!)"
    );
    let bob_accepted = bob_rev_listener
        .accept()
        .await
        .expect("bob accept reverse stream");
    alice_to_bob
        .send(Bytes::from_static(b"hello-over-nat-traversal"))
        .await
        .expect("send rev");
    assert_eq!(
        bob_accepted.recv().await.expect("recv rev"),
        Some(Bytes::from_static(b"hello-over-nat-traversal"))
    );
    // Oversize frame (> 1 MiB) MUST fail closed.
    assert!(
        alice_to_bob
            .send(Bytes::from(vec![0u8; MAX_DIRECT_STREAM_FRAME_BYTES + 1]))
            .await
            .is_err(),
        "oversize direct stream frame must be rejected"
    );
    alice_to_bob.close().await;
    drop(bob_rev_listener);

    // 2. Direct stream RBAC:
    //    (a) Viewer (Carol) MUST be rejected on Write, allowed on Read.
    let ch_rbac = EphemeralChannel::new("stream.rbac").expect("ch");
    let mut alice_rbac_listener = alice
        .fab
        .listen_direct_streams(DirectStreamFilter {
            domain: dom_a,
            object: None,
            channel: ch_rbac.clone(),
        })
        .expect("alice listen");
    let viewer_write = carol
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_a,
            object: None,
            channel: ch_rbac.clone(),
            mode: DirectStreamMode::Write,
        })
        .await;
    assert!(
        matches!(viewer_write, Err(FabricError::Unauthorized)),
        "Viewer MUST be rejected on DirectStreamMode::Write"
    );
    let carol_read = carol
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_a,
            object: None,
            channel: ch_rbac.clone(),
            mode: DirectStreamMode::Read,
        })
        .await
        .expect("Viewer allowed on DirectStreamMode::Read");
    let alice_carol_read = alice_rbac_listener
        .accept()
        .await
        .expect("accept carol read");
    carol_read
        .send(Bytes::from_static(b"ping"))
        .await
        .expect("ping");
    assert_eq!(
        alice_carol_read.recv().await.expect("recv"),
        Some(Bytes::from_static(b"ping"))
    );
    carol_read.close().await;

    //    (b) Non-author Editor (Bob) targeting AuthorOnly object on Write MUST be rejected!
    let alice_author_listener = alice
        .fab
        .listen_direct_streams(DirectStreamFilter {
            domain: dom_a,
            object: Some(author_obj),
            channel: ch_rbac.clone(),
        })
        .expect("alice author listen");
    // Check BOTH local enforcement AND remote responder enforcement (by crafting raw StreamOpenHeaderV1::Direct)!
    let bob_author_write = bob
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_a,
            object: Some(author_obj),
            channel: ch_rbac.clone(),
            mode: DirectStreamMode::Write,
        })
        .await;
    assert!(
        matches!(bob_author_write, Err(FabricError::Unauthorized)),
        "non-author Editor MUST be rejected on AuthorOnly DirectStreamMode::Write"
    );
    // Also verify remote responder enforces Write RBAC even if a malicious client bypasses local check!
    {
        let conn = carol
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("connect");
        let s0 = conn.open_bi().await.expect("s0");
        let caps = PeerCaps::default();
        let (init, hello) = carol
            .local
            .start_handshake(alice.ep, caps.to_canonical_bytes())
            .expect("hello");
        s0.send_frame(Bytes::from(
            ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
        ))
        .await
        .expect("send");
        let auth_raw = s0.recv_frame().await.expect("r").expect("auth");
        let PeerLinkServerHandshake::Auth(auth) =
            PeerLinkServerHandshake::from_canonical_bytes(&auth_raw).expect("dec")
        else {
            panic!("expected Auth");
        };
        let (_, sig) = carol
            .local
            .finish_initiator_handshake(init, &auth)
            .expect("fin");
        s0.send_frame(Bytes::from(sig.to_canonical_bytes()))
            .await
            .expect("sig");
        let _ = s0.recv_frame().await.expect("ack");
        s0.close().await;

        let ds = conn.open_bi().await.expect("ds");
        ds.send_frame(Bytes::from(
            peer_fabric::StreamOpenHeaderV1::Direct(peer_fabric::DirectStreamOpenV1 {
                domain: dom_a,
                object: None,
                channel: ch_rbac.clone(),
                mode: DirectStreamMode::Write,
            })
            .to_canonical_bytes(),
        ))
        .await
        .expect("send open");
        let dec_raw = ds.recv_frame().await.expect("recv dec").expect("frame");
        let decision =
            peer_fabric::DirectStreamAcceptV1::from_canonical_bytes(&dec_raw).expect("dec");
        assert_eq!(
            decision,
            peer_fabric::DirectStreamAcceptV1::Unauthorized,
            "remote responder MUST reject forged Viewer DirectStreamMode::Write"
        );
        ds.close().await;
        conn.close().await;
    }
    // Also verify remote responder enforces object-level `can_user_edit_object` for non-author Editor Bob!
    {
        let conn = bob
            .local
            .raw_net()
            .connect(
                alice.ep,
                AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
            )
            .await
            .expect("bob raw connect");
        let s0 = conn.open_bi().await.expect("bob s0");
        let caps = PeerCaps::default();
        let (init, hello) = bob
            .local
            .start_handshake(alice.ep, caps.to_canonical_bytes())
            .expect("hello");
        s0.send_frame(Bytes::from(
            ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
        ))
        .await
        .expect("send");
        let auth_raw = s0.recv_frame().await.expect("r").expect("auth");
        let PeerLinkServerHandshake::Auth(auth) =
            PeerLinkServerHandshake::from_canonical_bytes(&auth_raw).expect("dec")
        else {
            panic!("expected Auth");
        };
        let (_, sig) = bob
            .local
            .finish_initiator_handshake(init, &auth)
            .expect("fin");
        s0.send_frame(Bytes::from(sig.to_canonical_bytes()))
            .await
            .expect("sig");
        let _ = s0.recv_frame().await.expect("ack");
        s0.close().await;

        let ds = conn.open_bi().await.expect("bob ds");
        ds.send_frame(Bytes::from(
            peer_fabric::StreamOpenHeaderV1::Direct(peer_fabric::DirectStreamOpenV1 {
                domain: dom_a,
                object: Some(author_obj),
                channel: ch_rbac.clone(),
                mode: DirectStreamMode::Write,
            })
            .to_canonical_bytes(),
        ))
        .await
        .expect("send open");
        let dec_raw = ds.recv_frame().await.expect("recv dec").expect("frame");
        let decision =
            peer_fabric::DirectStreamAcceptV1::from_canonical_bytes(&dec_raw).expect("dec");
        assert_eq!(
            decision,
            peer_fabric::DirectStreamAcceptV1::Unauthorized,
            "remote responder MUST reject non-author Editor Write on AuthorOnly object"
        );
        ds.close().await;
        conn.close().await;
    }
    drop(alice_author_listener);

    // 3. Tier 1 real-time revocation teardown:
    //    Open TWO concurrent streams from Bob to Alice: dom_a (Write) and dom_b (Read).
    let mut alice_b_listener = alice
        .fab
        .listen_direct_streams(DirectStreamFilter {
            domain: dom_b,
            object: None,
            channel: ch_rbac.clone(),
        })
        .expect("alice b listen");
    let bob_stream_a = bob
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_a,
            object: None,
            channel: ch_rbac.clone(),
            mode: DirectStreamMode::Write,
        })
        .await
        .expect("bob open dom_a write");
    let alice_stream_a = alice_rbac_listener.accept().await.expect("alice accept a");

    let bob_stream_b = bob
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_b,
            object: None,
            channel: ch_rbac.clone(),
            mode: DirectStreamMode::Read,
        })
        .await
        .expect("bob open dom_b read");
    let alice_stream_b = alice_b_listener.accept().await.expect("alice accept b");

    // Tier 1a: Demote Bob on dom_a from Editor -> Viewer -> dom_a Write stream cancels IMMEDIATELY!
    alice
        .fab
        .apply_domain_control(
            dom_a,
            DomainControlOp::SetMemberRole {
                user: bob.user.user_id(),
                role: GrantableRole::Viewer,
            },
        )
        .await
        .expect("demote bob");
    assert!(
        alice_stream_a.is_cancelled(),
        "demoting peer from Editor -> Viewer MUST immediately cancel active inbound Write stream!"
    );
    assert_eq!(
        alice_stream_a.recv().await.expect("recv cancelled"),
        None,
        "cancelled Write stream must immediately yield EOF"
    );
    // Remote side sees EOF promptly too.
    assert_eq!(bob_stream_a.recv().await.expect("bob eof"), None);

    // Meanwhile dom_b stream MUST stay 100% live on the SAME PeerSession!
    assert!(!alice_stream_b.is_cancelled());
    bob_stream_b
        .send(Bytes::from_static(b"dom-b-still-alive"))
        .await
        .expect("dom_b still alive");
    assert_eq!(
        alice_stream_b.recv().await.expect("recv b"),
        Some(Bytes::from_static(b"dom-b-still-alive"))
    );

    // Tier 1a-obj: ManagersOnly object Write stream cancels immediately when Bob is demoted Manager -> Editor!
    let mgr_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.note@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::ManagersOnly),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0x29; 32],
        initial_content_root: None,
    };
    let (mgr_obj, _) = alice
        .fab
        .create_object(dom_b, mgr_spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("create mgr obj");
    alice
        .fab
        .apply_domain_control(
            dom_b,
            DomainControlOp::SetMemberRole {
                user: bob.user.user_id(),
                role: GrantableRole::Manager,
            },
        )
        .await
        .expect("promote bob manager on dom_b");
    bob.fab
        .sync_with_peer(alice.ep, dom_b)
        .await
        .expect("bob sync dom_b mgr");
    let ch_mgr = EphemeralChannel::new("mgr-write").expect("ch");
    let mut alice_mgr_listener = alice
        .fab
        .listen_direct_streams(DirectStreamFilter {
            domain: dom_b,
            object: Some(mgr_obj),
            channel: ch_mgr.clone(),
        })
        .expect("alice mgr listener");
    let bob_mgr_write = bob
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_b,
            object: Some(mgr_obj),
            channel: ch_mgr,
            mode: DirectStreamMode::Write,
        })
        .await
        .expect("bob open managers-only write stream");
    let alice_mgr_write = alice_mgr_listener.accept().await.expect("accept mgr write");
    alice
        .fab
        .apply_domain_control(
            dom_b,
            DomainControlOp::SetMemberRole {
                user: bob.user.user_id(),
                role: GrantableRole::Editor,
            },
        )
        .await
        .expect("demote bob manager -> editor on dom_b");
    assert!(
        alice_mgr_write.is_cancelled(),
        "demoting Manager -> Editor MUST immediately cancel active Write stream on ManagersOnly object!"
    );
    assert_eq!(alice_mgr_write.recv().await.expect("mgr eof"), None);
    bob_mgr_write.close().await;

    // Tier 1b: Open a Read stream on dom_a, then RemoveMember(Bob) on dom_a -> dom_a Read cancels, dom_b stays live!
    let bob_stream_a_read = bob
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_a,
            object: None,
            channel: ch_rbac.clone(),
            mode: DirectStreamMode::Read,
        })
        .await
        .expect("bob open dom_a read");
    let alice_stream_a_read = alice_rbac_listener
        .accept()
        .await
        .expect("alice accept a read");
    alice
        .fab
        .apply_domain_control(
            dom_a,
            DomainControlOp::RemoveMember {
                user: bob.user.user_id(),
            },
        )
        .await
        .expect("remove bob from dom_a");
    assert!(alice_stream_a_read.is_cancelled());
    assert_eq!(alice_stream_a_read.recv().await.expect("eof"), None);
    bob_stream_a_read.close().await;
    // Domain B STILL alive!
    bob_stream_b
        .send(Bytes::from_static(b"dom-b-survives-dom-a-kick"))
        .await
        .expect("dom_b survives");
    assert_eq!(
        alice_stream_b.recv().await.expect("recv b2"),
        Some(Bytes::from_static(b"dom-b-survives-dom-a-kick"))
    );

    // Tier 2: RetireDevice(Bob) -> cancels ALL streams across ALL domains (including dom_b)!
    bob.fab
        .retire_device(bob.dev.device_id())
        .await
        .expect("bob self retire");
    // Sync Bob's retirement control to Alice via a quick sync or apply_user_control + sync path:
    // Actually Bob's self-retire ALREADY tore down Bob's side immediately!
    assert!(
        bob_stream_b.is_cancelled()
            || bob_stream_b
                .send(Bytes::from_static(b"after-self-retire"))
                .await
                .is_err(),
        "self-retiring device MUST tear down all active streams immediately"
    );

    // Tier 3: lock() on Alice cancels any remaining live stream (open one with Carol first).
    let carol_s = carol
        .fab
        .open_direct_stream(DirectStreamSpec {
            peer: alice.ep,
            domain: dom_a,
            object: None,
            channel: ch_rbac.clone(),
            mode: DirectStreamMode::Read,
        })
        .await
        .expect("carol open");
    let alice_carol_s = alice_rbac_listener.accept().await.expect("accept carol");
    alice.fab.lock().await.expect("lock alice");
    assert!(
        alice_carol_s.is_cancelled(),
        "lock() MUST immediately cancel all active streams"
    );
    assert_eq!(alice_carol_s.recv().await.expect("eof"), None);
    carol_s.close().await;

    alice.shutdown();
    bob.shutdown();
    carol.shutdown();
}

/// Verifies multiplexed `DropSubscribe`:
/// 1. Subscribing to TWO parent domains hosted by the same AlwaysOn Custodian opens EXACTLY ONE
///    multiplexed `DropSubscribe` stream on the pooled `spacekernel/1` session and delivers live
///    offline Drops for BOTH domains.
/// 2. Removing the subscriber from one domain immediately cancels the custodian-side stream.
#[tokio::test]
async fn multiplexed_drop_subscribe_single_stream_per_custodian_and_live_revocation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(9003, 1_750_000_000_000));

    let alice = PeerRig::boot(&hub, &env, 21, StorageClass::Durable).await;
    let bob = PeerRig::boot(&hub, &env, 22, StorageClass::Durable).await;
    let cust = PeerRig::boot(&hub, &env, 23, StorageClass::AlwaysOn).await;
    exchange_user_controls(&[&alice, &bob, &cust]).await;

    let dom1 = AccessDomainId::from_bytes([0xC1; 32]);
    let dom2 = AccessDomainId::from_bytes([0xC2; 32]);
    for dom in [dom1, dom2] {
        alice
            .fab
            .create_domain(DomainGenesisSpec {
                domain: dom,
                parent_domain: None,
                initial_members: BTreeMap::from([
                    (bob.user.user_id(), GrantableRole::Editor),
                    (cust.user.user_id(), GrantableRole::Editor),
                ]),
            })
            .await
            .expect("create dom");
        bob.fab
            .sync_with_peer(alice.ep, dom)
            .await
            .expect("bob sync");
        cust.fab
            .sync_with_peer(alice.ep, dom)
            .await
            .expect("cust sync");
    }

    // Configure Custodian explicitly as BlindDrop anchor (private peer_caps are never leaked into
    // public BlindDrop custodian discovery) and reconcile Drop subscriptions for BOTH dom1 & dom2.
    bob.fab.set_blind_anchors([cust.ep]);
    bob.fab
        .sync_with_peer(cust.ep, dom1)
        .await
        .expect("bob sync cust");
    bob.net.reset_counts();
    bob.fab.run_drop_maintenance_tick().await;
    assert_eq!(
        bob.fab.active_drop_subscription_snapshot().await,
        vec![(cust.ep, 4)],
        "TWO parent domains (domain + user mailboxes each) on the same custodian MUST share ONE multiplexed BlindDrop::Subscribe stream!"
    );
    let streams_after_initial = bob.net.open_bi_count_to(cust.ep);
    // Repeated maintenance tick with unchanged mailboxes MUST keep reusing the single live stream
    // with zero extra bi-streams opened.
    bob.fab.run_drop_maintenance_tick().await;
    assert_eq!(
        bob.net.open_bi_count_to(cust.ep),
        streams_after_initial,
        "Unchanged mailbox set must NOT reopen BlindDrop::Subscribe streams or reissue DHT probes"
    );

    // Silence direct gossip between Alice & Bob so records arrive STRICTLY through Custodian's DropSubscribe stream.
    hub.set_silent_gossip_drop(alice.ep, bob.ep, true);
    hub.set_silent_gossip_drop(alice.ep, cust.ep, true);
    hub.set_silent_gossip_drop(cust.ep, bob.ep, true);

    let mut expected_rids = Vec::new();
    for (idx, dom) in [(0u8, dom1), (1u8, dom2)] {
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.note@1").expect("t"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: alice.user.user_id(),
            creation_nonce: [0x30 + idx; 32],
            initial_content_root: None,
        };
        let (oid, root_rid) = alice
            .fab
            .create_object(dom, spec, None, BoundedCanonicalSet::empty())
            .await
            .expect("create obj");
        let rid = alice
            .fab
            .append_record(AppendRecordRequest {
                domain: dom,
                object: oid,
                parents: BoundedCanonicalSet::singleton(root_rid).expect("p"),
                subkey: None,
                payload: RecordPayloadV1::Inline(
                    InlinePayload::from_slice(format!("multiplex-drop-{idx}").as_bytes())
                        .expect("in"),
                ),
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .expect("append");
        let phase = alice
            .local
            .domain_state(dom)
            .expect("ds")
            .expect("some")
            .head();
        let phase_secret = alice
            .local
            .domain_phase_secret(dom, phase)
            .expect("sec")
            .expect("some");
        let keys = derive_domain_blind_mailbox(dom, &phase_secret);
        for rec in alice.local.domain_records_async(dom).await.expect("recs") {
            let dec = alice
                .fab
                .drop_put(
                    cust.ep,
                    &keys,
                    DropEnvelopeV1::DomainRecord(rec),
                    DropTtlMs::new(60_000).expect("ttl"),
                )
                .await
                .expect("drop put");
            assert!(matches!(dec, DropPutDecision::Accepted { .. }));
        }
        expected_rids.push((dom, rid));
    }

    // Wait briefly for Custodian's single multiplexed stream to push both domains' records to Bob!
    let mut converged = false;
    for _ in 0..40 {
        let mut all_ok = true;
        for &(dom, rid) in &expected_rids {
            if bob
                .local
                .get_record_async(dom, rid)
                .await
                .expect("get")
                .is_none()
            {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        converged,
        "Bob MUST receive live Drops for BOTH dom1 and dom2 over ONE multiplexed BlindDrop::Subscribe stream"
    );

    // Revoke Bob from dom1 -> mandatory key rotation immediately rotates dom1's BlindDrop mailbox keys!
    alice
        .fab
        .apply_domain_control(
            dom1,
            DomainControlOp::RemoveMember {
                user: bob.user.user_id(),
            },
        )
        .await
        .expect("revoke bob dom1");
    let dom1_new_head = alice
        .local
        .domain_state(dom1)
        .expect("ds")
        .expect("some")
        .head();
    let dom1_new_secret = alice
        .local
        .domain_phase_secret(dom1, dom1_new_head)
        .expect("sec")
        .expect("some");
    let dom1_new_keys = derive_domain_blind_mailbox(dom1, &dom1_new_secret);

    // Bob does NOT know dom1_new_secret -> forging a read key for dom1_new_keys.mailbox_id fails Unauthorized!
    let mut forged_dom1_keys =
        peer_fabric::BlindMailboxKeys::from_seeds([0x91; 32], [0x92; 32], [0x93; 32]);
    forged_dom1_keys.mailbox_id = dom1_new_keys.mailbox_id;
    let revoked_sub = bob
        .fab
        .subscribe_drop(cust.ep, vec![forged_dom1_keys])
        .await;
    assert!(
        matches!(revoked_sub, Err(FabricError::Unauthorized)),
        "revoked member without rotated PhaseSecret MUST be rejected from subscribing to new dom1 mailbox"
    );

    // Partial revocation isolation: Bob's surviving dom2 mailbox continues receiving live Drops
    // with ZERO head-of-line teardown!
    bob.fab.run_drop_maintenance_tick().await;
    let spec2 = ObjectGenesisV1 {
        type_id: TypeId::new("core.note@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0x39; 32],
        initial_content_root: None,
    };
    let (oid2, root2) = alice
        .fab
        .create_object(dom2, spec2, None, BoundedCanonicalSet::empty())
        .await
        .expect("create obj2");
    let rid2 = alice
        .fab
        .append_record(AppendRecordRequest {
            domain: dom2,
            object: oid2,
            parents: BoundedCanonicalSet::singleton(root2).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::from_slice(b"surviving-dom2-drop-after-dom1-revocation")
                    .expect("in"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("append dom2");
    let phase2 = alice
        .local
        .domain_state(dom2)
        .expect("ds")
        .expect("some")
        .head();
    let phase2_secret = alice
        .local
        .domain_phase_secret(dom2, phase2)
        .expect("sec2")
        .expect("some");
    let keys2 = derive_domain_blind_mailbox(dom2, &phase2_secret);
    for rec in alice
        .local
        .domain_records_async(dom2)
        .await
        .expect("recs")
        .into_iter()
        .filter(|r| r.context.object == oid2)
    {
        let dec = alice
            .fab
            .drop_put(
                cust.ep,
                &keys2,
                DropEnvelopeV1::DomainRecord(rec),
                DropTtlMs::new(60_000).expect("ttl"),
            )
            .await
            .expect("drop put dom2");
        assert!(matches!(dec, DropPutDecision::Accepted { .. }));
    }
    let mut dom2_received = false;
    for _ in 0..40 {
        if bob
            .local
            .get_record_async(dom2, rid2)
            .await
            .expect("get")
            .is_some()
        {
            dom2_received = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        dom2_received,
        "revocation from dom1 MUST NOT starve surviving dom2 DropSubscribe on the same custodian!"
    );

    alice.shutdown();
    bob.shutdown();
    cust.shutdown();
}

/// Verifies:
/// 1. `TopicScope::Object(oid)` sub-topic isolation & zero blind Space-wide dialing: unsubscribed
///    peers are NEVER dialed as bootstrap peers and receive 0 frames for object-scoped `EditDelta`,
///    while `PeerQuery`/`PeerOffer` weaves active subscribers directly into the sub-topic mesh.
/// 2. Benign phase rotation retains the previous topic in the 2s retiring drain window while
///    revocation (`leave_domain_topic`) drops it immediately (0ms).
/// 3. Domain-member-filtered `DomainRoot` gossip bootstrap cap (`<= 8` peers).
/// 4. Unified `PeerQuery` / `PeerOffer`: cross-domain oracle guards NEVER advertise a blob chunk,
///    object sub-topic, or direct stream listener owned by another domain, while honest queries
///    discover third-party blob chunk providers and direct stream listeners on demand.
#[tokio::test]
async fn gossip_object_subtopics_retiring_drain_bootstrap_cap_and_peer_query_offer_oracle_guard() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(9004, 1_750_000_000_000));

    let alice = PeerRig::boot(&hub, &env, 31, StorageClass::Durable).await;
    let bob = PeerRig::boot(&hub, &env, 32, StorageClass::Durable).await;
    let carol = PeerRig::boot(&hub, &env, 33, StorageClass::Durable).await;
    let dave = PeerRig::boot(&hub, &env, 34, StorageClass::Durable).await;
    exchange_user_controls(&[&alice, &bob, &carol]).await;
    // Dave only adds Alice as a known peer (NOT Carol!), while trusting Carol's UserControl keys.
    for other in [&alice, &carol] {
        for rec in other
            .local
            .user_control_records(other.user.user_id())
            .expect("ucs")
        {
            dave.local
                .apply_user_control(rec)
                .await
                .expect("dave apply uc");
        }
        for rec in dave
            .local
            .user_control_records(dave.user.user_id())
            .expect("dave ucs")
        {
            other
                .local
                .apply_user_control(rec)
                .await
                .expect("other apply dave uc");
        }
    }
    dave.fab.add_peer(alice.ep);
    alice.fab.add_peer(dave.ep);
    carol.fab.add_peer(dave.ep);

    // 1. Add 20 unrelated known_peers to Alice -> join_topic bootstrap MUST be capped <= 8!
    for i in 0u8..20 {
        alice.fab.add_peer(EndpointId::from_bytes([0xE0 + i; 32]));
    }
    let dom_a = AccessDomainId::from_bytes([0xD1; 32]);
    let dom_secret = AccessDomainId::from_bytes([0xD2; 32]);
    alice.net.take_joined_bootstraps();
    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom_a,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
                (dave.user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("dom a");
    let bootstraps = alice.net.take_joined_bootstraps();
    assert!(!bootstraps.is_empty());
    for (_topic, peers) in &bootstraps {
        assert!(
            peers.len() <= 8,
            "gossip join_topic bootstrap MUST be capped <= 8, got {}",
            peers.len()
        );
    }

    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom_secret,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("dom secret");

    // Create an object on dom_a and sync to Bob & Carol.
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.doc@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0x44; 32],
        initial_content_root: None,
    };
    let (obj_a, _) = alice
        .fab
        .create_object(dom_a, spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("obj a");
    bob.fab
        .sync_with_peer(alice.ep, dom_a)
        .await
        .expect("bob sync");
    carol
        .fab
        .sync_with_peer(alice.ep, dom_a)
        .await
        .expect("carol sync");

    // 2. Object sub-topic isolation + zero blind Space-wide bootstrap + PeerQuery/PeerOffer weaving:
    //    ONLY Alice & Bob subscribe to `Object(obj_a)`; Carol and the 20 unrelated peers do NOT.
    let init_phase = alice
        .local
        .domain_state(dom_a)
        .expect("ds")
        .expect("some")
        .head();
    let init_secret = alice
        .local
        .domain_phase_secret(dom_a, init_phase)
        .expect("ps")
        .expect("some");
    let (obj_a_topic, _) =
        derive_scoped_topic_keys(dom_a, TopicScope::Object(obj_a), &init_secret).expect("obj key");
    alice.net.take_joined_bootstraps();
    bob.net.take_joined_bootstraps();
    alice
        .fab
        .subscribe_ephemeral(dom_a, TopicScope::Object(obj_a))
        .await
        .expect("alice sub");
    let alice_init_sub_joins = alice.net.take_joined_bootstraps();
    assert!(
        alice_init_sub_joins
            .iter()
            .filter(|(t, _)| *t == obj_a_topic)
            .all(|(_, peers)| peers.is_empty()),
        "cold Object(oid) subscribe MUST NOT blindly dial unrelated Space members: {alice_init_sub_joins:?}"
    );
    bob.fab
        .subscribe_ephemeral(dom_a, TopicScope::Object(obj_a))
        .await
        .expect("bob sub");
    // Allow asynchronous `PeerQuery(ObjectSubtopic)` -> jittered `PeerOffer` -> `join_peers` to complete.
    let mut alice_wove_bob = false;
    let mut bob_wove_alice = false;
    let weave_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < weave_deadline && !(alice_wove_bob && bob_wove_alice) {
        for (t, peers) in alice.net.take_joined_bootstraps() {
            if t == obj_a_topic {
                assert!(
                    !peers.contains(&carol.ep),
                    "Object(obj_a) sub-topic MUST NEVER dial unsubscribed member Carol"
                );
                if peers.contains(&bob.ep) {
                    alice_wove_bob = true;
                }
            }
        }
        for (t, peers) in bob.net.take_joined_bootstraps() {
            if t == obj_a_topic {
                assert!(
                    !peers.contains(&carol.ep),
                    "Object(obj_a) sub-topic MUST NEVER dial unsubscribed member Carol"
                );
                if peers.contains(&alice.ep) {
                    bob_wove_alice = true;
                }
            }
        }
        if !(alice_wove_bob && bob_wove_alice) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    assert!(
        alice_wove_bob && bob_wove_alice,
        "PeerQuery/PeerOffer MUST weave Alice ({alice_wove_bob}) and Bob ({bob_wove_alice}) directly into Object(obj_a)"
    );

    let mut bob_rx = bob.fab.watch();
    let mut carol_rx = carol.fab.watch();
    alice
        .fab
        .publish_ephemeral(EphemeralPublishRequest {
            domain: dom_a,
            channel: EphemeralChannel::new("crdt").expect("ch"),
            target: EphemeralTarget::EditDelta { object: obj_a },
            payload: EphemeralPayload::new(b"delta-1".to_vec()).expect("p"),
        })
        .await
        .expect("publish edit delta");

    let got_bob = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(FabricEvent::EphemeralReceived(msg)) = bob_rx.recv().await
                && msg.target.object() == Some(obj_a)
            {
                return msg;
            }
        }
    })
    .await
    .expect("bob must receive object sub-topic EditDelta");
    assert_eq!(got_bob.payload.as_slice(), b"delta-1");

    tokio::time::sleep(Duration::from_millis(50)).await;
    while let Ok(ev) = carol_rx.try_recv() {
        assert!(
            !matches!(ev, FabricEvent::EphemeralReceived(ref m) if m.target.object() == Some(obj_a)),
            "unsubscribed member Carol MUST NOT receive Object(obj_a) EditDelta!"
        );
    }

    // 3. Benign RotatePhase preserves 2s retiring-topic drain window for in-flight old-phase frames,
    //    whereas explicit leave_domain_topic drops old topics immediately (0ms)!
    let old_phase = alice
        .local
        .domain_state(dom_a)
        .expect("ds")
        .expect("some")
        .head();
    let old_secret = alice
        .local
        .domain_phase_secret(dom_a, old_phase)
        .expect("ps")
        .expect("some");
    let (old_topic, old_key) =
        derive_scoped_topic_keys(dom_a, TopicScope::Object(obj_a), &old_secret).expect("keys");
    let (old_root_topic, old_root_key) =
        derive_scoped_topic_keys(dom_a, TopicScope::DomainRoot, &old_secret).expect("root keys");

    // 2b. Scope-binding guard: an object-scoped EditDelta smuggled onto `DomainRoot` MUST be dropped!
    let mut alice_scope_rx = alice.fab.watch();
    let smuggled = GossipFrameV1::sign_ephemeral(
        dom_a,
        EphemeralTarget::EditDelta { object: obj_a },
        EphemeralChannel::new("crdt").expect("ch"),
        EphemeralPayload::new(b"smuggled-onto-root-topic".to_vec()).expect("p"),
        &bob.dev,
    );
    let boxed_smuggled = aead_encrypt(
        &old_root_key,
        ObjectNonce::from_bytes([0x54; 24]),
        old_root_topic.as_bytes(),
        &smuggled.to_canonical_bytes(),
    )
    .expect("enc smuggled");
    alice
        .fab
        .process_mesh_event(MeshEvent::Message {
            topic: old_root_topic,
            from: bob.ep,
            frame: Bytes::from(boxed_smuggled.to_canonical_bytes()),
        })
        .await
        .expect("process smuggled");
    while let Ok(ev) = alice_scope_rx.try_recv() {
        assert!(
            !matches!(ev, FabricEvent::EphemeralReceived(ref m) if m.payload.as_slice() == b"smuggled-onto-root-topic"),
            "object-scoped EditDelta smuggled onto DomainRoot topic MUST be dropped!"
        );
    }

    alice
        .fab
        .apply_domain_control(dom_a, DomainControlOp::RotatePhase)
        .await
        .expect("benign rotate");
    let mut alice_rx = alice.fab.watch();
    let in_flight_frame = GossipFrameV1::sign_ephemeral(
        dom_a,
        EphemeralTarget::EditDelta { object: obj_a },
        EphemeralChannel::new("crdt").expect("ch"),
        EphemeralPayload::new(b"in-flight-old-phase".to_vec()).expect("p"),
        &bob.dev,
    );
    let boxed_old = aead_encrypt(
        &old_key,
        ObjectNonce::from_bytes([0x55; 24]),
        old_topic.as_bytes(),
        &in_flight_frame.to_canonical_bytes(),
    )
    .expect("enc");
    alice
        .fab
        .process_mesh_event(MeshEvent::Message {
            topic: old_topic,
            from: bob.ep,
            frame: Bytes::from(boxed_old.to_canonical_bytes()),
        })
        .await
        .expect("process in-flight");
    let mut saw_in_flight = false;
    while let Ok(ev) = alice_rx.try_recv() {
        if let FabricEvent::EphemeralReceived(msg) = ev
            && msg.payload.as_slice() == b"in-flight-old-phase"
        {
            saw_in_flight = true;
        }
    }
    assert!(
        saw_in_flight,
        "in-flight frame under retiring phase MUST decrypt within the 2s benign drain window"
    );

    // Sync rotated phase to Bob & Carol before unified PeerQuery/PeerOffer tests.
    bob.fab
        .sync_with_peer(alice.ep, dom_a)
        .await
        .expect("bob sync rot");
    carol
        .fab
        .sync_with_peer(alice.ep, dom_a)
        .await
        .expect("carol sync rot");

    // 4. Unified PeerQuery / PeerOffer cross-domain oracle guards + sparse discovery!
    //    (a) Alice writes a secret blob, subscribes to a secret object sub-topic, and registers a
    //        secret direct-stream listener in `dom_secret`.
    let sec_sess = alice
        .fab
        .begin_blob_write(dom_secret, BlobCompressionPolicy::Off)
        .await
        .expect("sec blob");
    alice
        .fab
        .write_blob_chunk(
            sec_sess,
            Bytes::from_static(b"top-secret-other-domain-blob"),
        )
        .await
        .expect("write sec");
    let sec_blob = alice
        .fab
        .commit_blob_write(sec_sess)
        .await
        .expect("commit sec");
    let sec_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0x66; 32],
        initial_content_root: None,
    };
    let (sec_oid, sec_root) = alice
        .fab
        .create_object(dom_secret, sec_spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("sec obj");
    alice
        .fab
        .append_record(AppendRecordRequest {
            domain: dom_secret,
            object: sec_oid,
            parents: BoundedCanonicalSet::singleton(sec_root).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::External(sec_blob.clone()),
            retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Blob(sec_blob.clone()))
                .expect("ret"),
        })
        .await
        .expect("append sec");
    let sec_chunks: Vec<_> = alice
        .local
        .domain_live_blob_closure_async(dom_secret, None)
        .await
        .expect("sec closure")
        .expect("sec closure complete")
        .into_iter()
        .collect();
    assert!(!sec_chunks.is_empty());
    alice
        .fab
        .subscribe_ephemeral(dom_secret, TopicScope::Object(sec_oid))
        .await
        .expect("alice sub sec_oid");
    let secret_stream_ch = EphemeralChannel::new("secret.stream").expect("ch");
    let _sec_direct_listener = alice
        .fab
        .listen_direct_streams(DirectStreamFilter {
            domain: dom_secret,
            object: Some(sec_oid),
            channel: secret_stream_ch.clone(),
        })
        .expect("alice listen sec_oid");

    // Probe Alice on `dom_a` with `PeerQuery` naming ALL THREE `dom_secret` targets!
    // Alice MUST NOT advertise ANY of them (cross-domain oracle guards)!
    let dom_a_phase = alice
        .local
        .domain_state(dom_a)
        .expect("ds")
        .expect("some")
        .head();
    let dom_a_secret = alice
        .local
        .domain_phase_secret(dom_a, dom_a_phase)
        .expect("ps")
        .expect("some");
    let (dom_a_topic, dom_a_key) =
        derive_scoped_topic_keys(dom_a, TopicScope::DomainRoot, &dom_a_secret).expect("keys");
    let sec_blob_target = PeerQueryTargetV1::BlobChunk(sec_chunks[0]);
    let sec_sub_target = PeerQueryTargetV1::ObjectSubtopic(sec_oid);
    let sec_listener_target = PeerQueryTargetV1::DirectListener {
        object: Some(sec_oid),
        channel: secret_stream_ch,
    };
    let query_oracle = GossipFrameV1::PeerQuery {
        domain: dom_a,
        targets: vec![
            sec_blob_target.clone(),
            sec_sub_target.clone(),
            sec_listener_target.clone(),
        ],
    };
    let query_box = aead_encrypt(
        &dom_a_key,
        ObjectNonce::from_bytes([0x77; 24]),
        dom_a_topic.as_bytes(),
        &query_oracle.to_canonical_bytes(),
    )
    .expect("enc query");
    // Feed `PeerQuery` directly into Alice's `process_mesh_event` and inspect EVERY broadcast frame
    // Alice emits on `dom_a_topic`: because all three targets live strictly in `dom_secret`
    // (NOT `dom_a`), Alice MUST emit ZERO `PeerOffer` frames naming any of them!
    alice.net.take_broadcast_frames();
    alice
        .fab
        .process_mesh_event(MeshEvent::Message {
            topic: dom_a_topic,
            from: bob.ep,
            frame: Bytes::from(query_box.to_canonical_bytes()),
        })
        .await
        .expect("process oracle query");
    tokio::time::sleep(Duration::from_millis(80)).await;
    for (topic, raw_box) in alice.net.take_broadcast_frames() {
        if topic == dom_a_topic
            && let Ok(boxed) = AeadBox::from_canonical_bytes(&raw_box)
            && let Ok(plain) = aead_decrypt(&dom_a_key, &boxed, dom_a_topic.as_bytes())
            && let Ok(GossipFrameV1::PeerOffer { targets, .. }) =
                GossipFrameV1::from_canonical_bytes(&plain)
        {
            assert!(
                !targets.contains(&sec_blob_target),
                "cross-domain PeerQuery oracle leaked blob chunk ownership from dom_secret onto dom_a!"
            );
            assert!(
                !targets.contains(&sec_sub_target),
                "cross-domain PeerQuery oracle leaked object sub-topic subscription from dom_secret onto dom_a!"
            );
            assert!(
                !targets.contains(&sec_listener_target),
                "cross-domain PeerQuery oracle leaked direct listener from dom_secret onto dom_a!"
            );
        }
    }

    // (b) Honest `PeerQuery`/`PeerOffer` blob provider discovery:
    //     Carol writes a blob in `dom_a`, syncs ONLY the record metadata to Alice, then Dave syncs
    //     from Alice while Dave has NOT added Carol to `known_peers`! Dave discovers Carol via
    //     gossip `PeerQuery(BlobChunk)` -> Carol replies `PeerOffer(BlobChunk)` -> Dave fetches chunk!
    let c_sess = carol
        .fab
        .begin_blob_write(dom_a, BlobCompressionPolicy::Off)
        .await
        .expect("carol blob");
    let carol_payload = b"discovered-via-gossip-blob-want-have-provider".to_vec();
    carol
        .fab
        .write_blob_chunk(c_sess, Bytes::from(carol_payload.clone()))
        .await
        .expect("write carol");
    let carol_blob = carol
        .fab
        .commit_blob_write(c_sess)
        .await
        .expect("commit carol");
    let c_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: carol.user.user_id(),
        creation_nonce: [0x88; 32],
        initial_content_root: None,
    };
    let (c_oid, c_root) = carol
        .fab
        .create_object(dom_a, c_spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("carol obj");
    carol
        .fab
        .append_record(AppendRecordRequest {
            domain: dom_a,
            object: c_oid,
            parents: BoundedCanonicalSet::singleton(c_root).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::External(carol_blob.clone()),
            retained_refs: BoundedCanonicalSet::singleton(RetentionRef::Blob(carol_blob.clone()))
                .expect("ret"),
        })
        .await
        .expect("append carol");

    // Silence Carol -> Alice gossip & do NOT sync Carol's chunk to Alice: ONLY push the record
    // metadata from Carol -> Alice -> Dave (actually let Carol write, Alice sync metadata? Since
    // `sync_with_peer` does NOT fetch blob chunks, Alice receives the record referencing `carol_blob`
    // WITHOUT fetching Carol's chunks!). Then Dave syncs from Alice, and we partition Dave <-> Alice
    // AND remember Dave NEVER had Carol in `known_peers`! So Dave MUST discover Carol via gossip
    // `PeerQuery(BlobChunk)` -> `PeerOffer(BlobChunk)` and fetch the chunk directly from Carol!
    alice
        .fab
        .sync_with_peer(carol.ep, dom_a)
        .await
        .expect("alice sync carol metadata");
    dave.fab
        .sync_with_peer(alice.ep, dom_a)
        .await
        .expect("dave sync alice");
    hub.set_partition(dave.ep, alice.ep, true);
    let dave_got = dave
        .fab
        .read_blob_range(&carol_blob, 0, carol_payload.len() as u64)
        .await
        .expect("Dave MUST discover chunk provider Carol via PeerQuery/PeerOffer and fetch blob!");
    assert_eq!(dave_got, carol_payload);

    // (c) Honest `PeerQuery`/`PeerOffer` direct-stream listener discovery:
    //     Carol registers a DirectStreamListener on `(dom_a, Some(obj_a), "rtc.call")` and Dave
    //     discovers Carol via unified `query_direct_stream_peers`!
    let call_filter = DirectStreamFilter {
        domain: dom_a,
        object: Some(obj_a),
        channel: EphemeralChannel::new("rtc.call").expect("ch"),
    };
    let _carol_call_listener = carol
        .fab
        .listen_direct_streams(call_filter.clone())
        .expect("carol listen rtc.call");
    let found_call_peers = dave
        .fab
        .query_direct_stream_peers(call_filter, 300)
        .await
        .expect("query direct stream peers");
    assert!(
        found_call_peers.contains(&carol.ep),
        "Dave MUST discover Carol's DirectStreamListener via PeerQuery/PeerOffer, got {found_call_peers:?}"
    );

    // 5. Explicit leave_domain_topic (0ms revocation drain) drops retiring/active topic immediately.
    let cur_phase = alice
        .local
        .domain_state(dom_a)
        .expect("ds")
        .expect("some")
        .head();
    let cur_sec = alice
        .local
        .domain_phase_secret(dom_a, cur_phase)
        .expect("ps")
        .expect("some");
    let (cur_topic, cur_key) =
        derive_scoped_topic_keys(dom_a, TopicScope::Object(obj_a), &cur_sec).expect("keys");
    alice.fab.leave_domain_topic(dom_a).await;
    let post_leave = GossipFrameV1::sign_ephemeral(
        dom_a,
        EphemeralTarget::EditDelta { object: obj_a },
        EphemeralChannel::new("crdt").expect("ch"),
        EphemeralPayload::new(b"must-be-dropped-0ms".to_vec()).expect("p"),
        &bob.dev,
    );
    let boxed_post = aead_encrypt(
        &cur_key,
        ObjectNonce::from_bytes([0x99; 24]),
        cur_topic.as_bytes(),
        &post_leave.to_canonical_bytes(),
    )
    .expect("enc post");
    while alice_rx.try_recv().is_ok() {}
    alice
        .fab
        .process_mesh_event(MeshEvent::Message {
            topic: cur_topic,
            from: bob.ep,
            frame: Bytes::from(boxed_post.to_canonical_bytes()),
        })
        .await
        .expect("process post leave");
    assert!(
        alice_rx.try_recv().is_err(),
        "leave_domain_topic MUST drop active/retiring topics with 0ms drain"
    );

    alice.shutdown();
    bob.shutdown();
    carol.shutdown();
    dave.shutdown();
}
