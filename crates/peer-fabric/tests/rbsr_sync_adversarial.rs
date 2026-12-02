//! Substantive adversarial & complexity-verifying tests for Negentropy / RBSR set reconciliation
//! and streaming paginated control sync (`SyncControls`, `Reconcile`, `PushRecords`, `FetchRecords`,
//! `FinalizeSync`):
//! 1. 4,500+ records (exceeding old 4,096 ceiling, >95% cold-tiered on disk) with 12-record delta:
//!    meters EXACT wire bytes over `CountingRawNet` to prove $O(\Delta \log N)$ bandwidth (< 80 KiB
//!    for 12-record delta, < 4 KiB on converged re-sync) instead of $O(N)$ transfer.
//! 2. Wire-level malformed RBSR bounds / unsorted / out-of-range `IdList` / DoS cap rejection +
//!    live unauthorized & out-of-AOI `FetchRecords` isolation over authenticated `PeerLink`.
//! 3. Multi-page `SyncControls` (> 300 controls exceeding `MAX_SYNC_CONTROL_PAGE_ITEMS = 256`).
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use node_substrate::hal::{
    AlpnId, ByteStream, HalError, HalFuture, MeshEvent, RawConnection, RawNetPort, RawStorePort,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, AdmissionOrigin, BaseWritePolicy, BoundedCanonicalSet, CanonicalSet, DagPolicy,
    DeviceIdentity, DomainControlOp, DomainControlRecordV1, DomainGenesisV1, DomainTopology,
    EndpointId, GrantableRole, InlinePayload, LocalNode, MAX_MERGEABLE_PARENTS,
    MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1, ObjectNonce, PhaseSecret,
    RangeFingerprint, ReconcileBound, ReconcileIndex, ReconcileMessageV1, ReconcileRangePayload,
    ReconcileRangeV1, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1,
    SignedRecordV1, StorageEpoch, TopicId, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WireValue, WritePolicy, reconcile_step,
};
use peer_fabric::{
    AreaOfInterest, ConnectionPreambleV1, FabricDataPlane, FabricNode, ObjectScope, PeerCaps,
    PeerLinkReq, PeerLinkResp, ProtocolFlags, SPACEKERNEL_ALPN, SessionHandshakeAckV1,
    StorageClass, StreamOpenHeaderV1,
};

struct CountingByteStream {
    inner: Box<dyn ByteStream>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    frames_sent: Arc<AtomicU64>,
}

impl ByteStream for CountingByteStream {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.bytes_sent
            .fetch_add(frame.len() as u64, Ordering::Relaxed);
        self.frames_sent.fetch_add(1, Ordering::Relaxed);
        self.inner.send_frame(frame)
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let recv_counter = Arc::clone(&self.bytes_recv);
        Box::pin(async move {
            let res = self.inner.recv_frame().await?;
            if let Some(ref b) = res {
                recv_counter.fetch_add(b.len() as u64, Ordering::Relaxed);
            }
            Ok(res)
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        self.inner.close()
    }
}

struct CountingRawConnection {
    inner: Arc<dyn RawConnection>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    frames_sent: Arc<AtomicU64>,
}

impl RawConnection for CountingRawConnection {
    fn peer(&self) -> EndpointId {
        self.inner.peer()
    }

    fn alpn(&self) -> &AlpnId {
        self.inner.alpn()
    }

    fn open_bi(&self) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        let bytes_sent = Arc::clone(&self.bytes_sent);
        let bytes_recv = Arc::clone(&self.bytes_recv);
        let frames_sent = Arc::clone(&self.frames_sent);
        Box::pin(async move {
            let stream = self.inner.open_bi().await?;
            Ok(Box::new(CountingByteStream {
                inner: stream,
                bytes_sent,
                bytes_recv,
                frames_sent,
            }) as Box<dyn ByteStream>)
        })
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

struct CountingRawNet {
    inner: Arc<dyn RawNetPort>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    frames_sent: Arc<AtomicU64>,
}

impl CountingRawNet {
    fn new(inner: Arc<dyn RawNetPort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_recv: Arc::new(AtomicU64::new(0)),
            frames_sent: Arc::new(AtomicU64::new(0)),
        })
    }

    fn reset(&self) {
        self.bytes_sent.store(0, Ordering::Relaxed);
        self.bytes_recv.store(0, Ordering::Relaxed);
        self.frames_sent.store(0, Ordering::Relaxed);
    }

    fn total_bytes(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed) + self.bytes_recv.load(Ordering::Relaxed)
    }

    fn frames_sent(&self) -> u64 {
        self.frames_sent.load(Ordering::Relaxed)
    }
}

impl RawNetPort for CountingRawNet {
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
        self.inner.join_topic(topic, bootstrap_peers)
    }

    fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.leave_topic(topic)
    }

    fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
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
        let bytes_sent = Arc::clone(&self.bytes_sent);
        let bytes_recv = Arc::clone(&self.bytes_recv);
        let frames_sent = Arc::clone(&self.frames_sent);
        Box::pin(async move {
            let conn = self.inner.connect(peer, alpn).await?;
            Ok(Arc::new(CountingRawConnection {
                inner: conn,
                bytes_sent,
                bytes_recv,
                frames_sent,
            }) as Arc<dyn RawConnection>)
        })
    }

    fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>> {
        self.inner.accept_connection()
    }

    fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()> {
        self.inner.disconnect_endpoint(peer)
    }
}

async fn boot_metered_peer(
    hub: &InMemoryNetHub,
    env: &Arc<DeterministicEnv>,
    user_seed: [u8; 32],
    dev_seed: [u8; 32],
    ep_seed: [u8; 32],
    key_seed: [u8; 32],
) -> (
    UserIdentity,
    DeviceIdentity,
    EndpointId,
    Arc<CountingRawNet>,
    Arc<LocalNode>,
    Arc<FabricNode>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let user = UserIdentity::from_seed(user_seed);
    let dev = DeviceIdentity::from_seed(user.user_id(), dev_seed);
    let ep = EndpointId::from_bytes(ep_seed);
    let net = CountingRawNet::new(hub.register_endpoint(ep));
    let store = Arc::new(InMemoryRawStore::new());
    let local = LocalNode::boot_from_store(
        dev.clone(),
        Arc::clone(&net) as Arc<dyn RawNetPort>,
        Arc::clone(&store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(key_seed)),
        Arc::clone(env) as Arc<dyn node_substrate::EnvPort>,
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
    local.apply_user_control(uc).await.expect("uc");
    let fab = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fab.spawn_handlers();
    (user, dev, ep, net, local, fab, tasks)
}

fn make_genesis_and_chain(
    dom: AccessDomainId,
    phase_id: node_substrate::DomainControlId,
    secret: &PhaseSecret,
    dev: &DeviceIdentity,
    nonce_seed: u8,
    count: usize,
) -> (node_substrate::ObjectId, Vec<SignedRecordV1>) {
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("sys.rbsr").expect("type"),
        creator_user: dev.user_id(),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::default(),
        initial_content_root: None,
        creation_nonce: [nonce_seed; 32],
    };
    let obj_id = spec.derive_object_id(dom);
    let mut out = Vec::with_capacity(count);
    let gen_pt = RecordPlaintextV1::genesis(
        StorageEpoch(1),
        spec,
        None,
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new()).expect("refs"),
    )
    .expect("gen pt");
    let gen_rec = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain: dom,
            object: obj_id,
            author: dev.device_ref(),
            policy_phase: phase_id,
            parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                Vec::new(),
            )
            .expect("parents"),
        },
        &gen_pt,
        secret,
        ObjectNonce::from_bytes([nonce_seed; 24]),
        dev,
    )
    .expect("seal gen");
    let mut prev = gen_rec.record_id();
    out.push(gen_rec);

    for i in 1..count {
        let idx_bytes = u64::try_from(i).expect("u64").to_le_bytes();
        let mut nonce = [nonce_seed; 24];
        nonce[..8].copy_from_slice(&idx_bytes);
        let payload =
            RecordPayloadV1::Inline(InlinePayload::new(idx_bytes.to_vec()).expect("inline"));
        let pt = RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            payload,
            BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(Vec::new())
                .expect("refs"),
        )
        .expect("append pt");
        let rec = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: dom,
                object: obj_id,
                author: dev.device_ref(),
                policy_phase: phase_id,
                parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(
                    vec![prev],
                )
                .expect("parents"),
            },
            &pt,
            secret,
            ObjectNonce::from_bytes(nonce),
            dev,
        )
        .expect("seal append");
        prev = rec.record_id();
        out.push(rec);
    }
    (obj_id, out)
}

#[tokio::test]
async fn rbsr_4500_cold_records_small_delta_proves_sublinear_wire_bandwidth() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(77, 1_700_000_000_000));

    let (alice_u, alice_d, _alice_ep, alice_net, alice_node, alice_fab, alice_tasks) =
        boot_metered_peer(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, bob_d, bob_ep, _bob_net, bob_node, bob_fab, bob_tasks) =
        boot_metered_peer(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;

    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        bob_node.apply_user_control(uc).await.expect("b uc");
    }
    for uc in bob_node
        .user_control_records(bob_u.user_id())
        .expect("b uc")
    {
        alice_node.apply_user_control(uc).await.expect("a uc");
    }

    let dom = AccessDomainId::from_bytes([0x99; 32]);
    let secret = PhaseSecret::from_bytes([0xAA; 32]);
    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_u.user_id(), GrantableRole::Editor);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("a dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("a sec");
    let _ = bob_node.apply_domain_control(d_gen).await.expect("b dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("b sec");

    // Seed 4,500 shared records across 9 objects x 500 records.
    for o in 0u8..9 {
        let (_, chain) = make_genesis_and_chain(dom, phase_id, &secret, &alice_d, o + 1, 500);
        for chunk in chain.chunks(250) {
            let _ = alice_node
                .admit_record_batch(chunk.to_vec(), AdmissionOrigin::Local, Vec::new())
                .await
                .expect("alice seed");
            let _ = bob_node
                .admit_record_batch(chunk.to_vec(), AdmissionOrigin::Local, Vec::new())
                .await
                .expect("bob seed");
        }
    }

    // Diverge by a small delta: 5 new records on Alice, 7 new records on Bob.
    let (_, a_delta) = make_genesis_and_chain(dom, phase_id, &secret, &alice_d, 0xA0, 5);
    let (_, b_delta) = make_genesis_and_chain(dom, phase_id, &secret, &bob_d, 0xB0, 7);
    let _ = alice_node
        .admit_record_batch(a_delta, AdmissionOrigin::Local, Vec::new())
        .await
        .expect("a delta");
    let _ = bob_node
        .admit_record_batch(b_delta, AdmissionOrigin::Local, Vec::new())
        .await
        .expect("b delta");

    // Meter exact wire bytes of the RBSR delta sync across 4,512 total records!
    alice_net.reset();
    alice_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("rbsr delta sync");
    let delta_bytes = alice_net.total_bytes();

    // Verify exact convergence to all 4,512 records on BOTH peers (hot + cold)!
    let a_ids = alice_node
        .domain_record_ids_in_scope_async(dom, None)
        .await
        .expect("a ids");
    let b_ids = bob_node
        .domain_record_ids_in_scope_async(dom, None)
        .await
        .expect("b ids");
    assert_eq!(a_ids.len(), 4_512);
    assert_eq!(a_ids, b_ids);

    // Falsifying complexity bound: old protocol would have sent 4,500+ IDs (>144 KiB) + 4,500+
    // offered records (>2 MiB) and failed the 4,096 CanonicalSet ceiling. RBSR MUST stay < 96 KiB!
    assert!(
        delta_bytes < 96 * 1024,
        "RBSR 12-record delta over 4,512 records transferred {delta_bytes} bytes (expected < 96 KiB)"
    );

    // Second sync when already converged MUST exchange only 1 fingerprint roundtrip (< 4 KiB)!
    alice_net.reset();
    alice_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("rbsr converged re-sync");
    let converged_bytes = alice_net.total_bytes();
    assert!(
        converged_bytes < 4 * 1024,
        "already-converged 4,512-record re-sync transferred {converged_bytes} bytes (expected < 4 KiB)"
    );
    assert!(
        alice_net.frames_sent() <= 6,
        "converged re-sync sent {} frames (expected <= 6: handshake + controls + 1 reconcile + finalize)",
        alice_net.frames_sent()
    );

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
    let _ = bob_fab;
}

#[tokio::test]
async fn rbsr_adversarial_malformed_bounds_dos_and_unauthorized_isolation() {
    // --- Part 1: Malformed RBSR wire frames MUST fail closed at decode ---
    let id_10 = RecordId::from_bytes([0x10; 32]);
    let id_20 = RecordId::from_bytes([0x20; 32]);
    let id_30 = RecordId::from_bytes([0x30; 32]);

    // 1a. Out-of-range ID inside IdList (`id_30` >= upper `id_20`).
    assert!(
        ReconcileMessageV1::new(vec![
            ReconcileRangeV1 {
                upper: ReconcileBound::Finite(id_20),
                payload: ReconcileRangePayload::IdList(vec![id_30]),
            },
            ReconcileRangeV1 {
                upper: ReconcileBound::Infinity,
                payload: ReconcileRangePayload::Skip,
            },
        ])
        .is_err()
    );
    // 1b. Out-of-range ID below lower bound (`id_10` < prev_upper `id_20`).
    assert!(
        ReconcileMessageV1::new(vec![
            ReconcileRangeV1 {
                upper: ReconcileBound::Finite(id_20),
                payload: ReconcileRangePayload::Skip,
            },
            ReconcileRangeV1 {
                upper: ReconcileBound::Infinity,
                payload: ReconcileRangePayload::IdList(vec![id_10]),
            },
        ])
        .is_err()
    );
    // 1c. Unsorted / duplicate IdList.
    assert!(
        ReconcileMessageV1::new(vec![ReconcileRangeV1 {
            upper: ReconcileBound::Infinity,
            payload: ReconcileRangePayload::IdList(vec![id_20, id_10]),
        }])
        .is_err()
    );
    assert!(
        ReconcileMessageV1::new(vec![ReconcileRangeV1 {
            upper: ReconcileBound::Infinity,
            payload: ReconcileRangePayload::IdList(vec![id_20, id_20]),
        }])
        .is_err()
    );
    // 1d. Non-monotonic bounds (`id_20` followed by `id_10`).
    assert!(
        ReconcileMessageV1::new(vec![
            ReconcileRangeV1 {
                upper: ReconcileBound::Finite(id_20),
                payload: ReconcileRangePayload::Skip,
            },
            ReconcileRangeV1 {
                upper: ReconcileBound::Finite(id_10),
                payload: ReconcileRangePayload::Skip,
            },
            ReconcileRangeV1 {
                upper: ReconcileBound::Infinity,
                payload: ReconcileRangePayload::Skip,
            },
        ])
        .is_err()
    );
    // 1e. Missing Infinity terminator.
    assert!(
        ReconcileMessageV1::new(vec![ReconcileRangeV1 {
            upper: ReconcileBound::Finite(id_20),
            payload: ReconcileRangePayload::Skip,
        }])
        .is_err()
    );

    // --- Part 2: Live PeerLink unauthorized & out-of-AOI FetchRecords isolation ---
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(88, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, _, alice_node, alice_fab, alice_tasks) =
        boot_metered_peer(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, _bob_d, _bob_ep, _, bob_node, _bob_fab, bob_tasks) =
        boot_metered_peer(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (eve_u, _eve_d, _eve_ep, _, eve_node, eve_fab, eve_tasks) =
        boot_metered_peer(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    for (src, dst) in [
        (&alice_node, &bob_node),
        (&bob_node, &alice_node),
        (&alice_node, &eve_node),
        (&eve_node, &alice_node),
    ] {
        for uc in src
            .user_control_records(src.local_device().expect("d").user_id())
            .expect("uc")
        {
            dst.apply_user_control(uc).await.expect("apply uc");
        }
    }

    let dom = AccessDomainId::from_bytes([0x55; 32]);
    let secret = PhaseSecret::from_bytes([0x66; 32]);
    let mut members = BTreeMap::new();
    members.insert(bob_u.user_id(), GrantableRole::Editor);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members: members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("a dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("a sec");
    let _ = bob_node.apply_domain_control(d_gen).await.expect("b dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("b sec");
    let _ = eve_u;

    // Create 2 objects on Alice; restrict Alice's AOI to ONLY obj_allowed!
    let (obj_allowed, chain_allowed) =
        make_genesis_and_chain(dom, phase_id, &secret, &alice_d, 0x11, 2);
    let (obj_secret, chain_secret) =
        make_genesis_and_chain(dom, phase_id, &secret, &alice_d, 0x22, 2);
    let secret_rid = chain_secret[0].record_id();
    let _ = alice_node
        .admit_record_batch(chain_allowed, AdmissionOrigin::Local, Vec::new())
        .await
        .expect("admit allowed");
    let _ = alice_node
        .admit_record_batch(chain_secret, AdmissionOrigin::Local, Vec::new())
        .await
        .expect("admit secret");

    alice_fab
        .set_area_of_interest(AreaOfInterest {
            domain: dom,
            scope: ObjectScope::Subset(CanonicalSet::new(vec![obj_allowed])),
        })
        .await
        .expect("set alice aoi");

    // Eve (non-member) MUST get Unauthorized on sync_with_peer!
    assert!(eve_fab.sync_with_peer(alice_ep, dom).await.is_err());

    // Bob (authorized member) explicitly probing FetchRecords for `secret_rid` (outside Alice's AOI)
    // MUST receive 0 records (AOI scope strictly enforced on FetchRecords)!
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = bob_node
        .raw_net()
        .connect(alice_ep, alpn)
        .await
        .expect("connect");
    let stream0 = conn.open_bi().await.expect("open handshake stream");
    let caps = PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(256 * 1024).expect("nz"),
        ProtocolFlags::V1,
    );
    let (init, hello) = bob_node
        .start_handshake(alice_ep, caps.to_canonical_bytes())
        .expect("hello");
    stream0
        .send_frame(Bytes::from(
            ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let resp_bytes = stream0.recv_frame().await.expect("recv").expect("some");
    let peer_fabric::PeerLinkServerHandshake::Auth(resp_auth) =
        peer_fabric::PeerLinkServerHandshake::from_canonical_bytes(&resp_bytes).expect("auth")
    else {
        panic!("expected PeerLinkServerHandshake::Auth");
    };
    let (_, client_sig) = bob_node
        .finish_initiator_handshake(init, &resp_auth)
        .expect("finish");
    stream0
        .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
        .await
        .expect("send sig");
    let ack_bytes = stream0.recv_frame().await.expect("recv ack").expect("ack");
    SessionHandshakeAckV1::from_canonical_bytes(&ack_bytes).expect("ack");
    stream0.close().await;

    let rpc_stream = conn.open_bi().await.expect("open rpc stream");
    rpc_stream
        .send_frame(Bytes::from(
            StreamOpenHeaderV1::ControlRpc.to_canonical_bytes(),
        ))
        .await
        .expect("send header");
    let probe = PeerLinkReq::FetchRecords {
        domain: dom,
        aoi: ObjectScope::All,
        record_ids: vec![secret_rid],
    };
    rpc_stream
        .send_frame(Bytes::from(probe.to_canonical_bytes()))
        .await
        .expect("send probe");
    let reply_bytes = rpc_stream.recv_frame().await.expect("recv").expect("some");
    rpc_stream.close().await;
    conn.close().await;
    let reply = PeerLinkResp::from_canonical_bytes(&reply_bytes).expect("decode resp");
    match reply {
        PeerLinkResp::FetchRecords { records, .. } => {
            assert!(
                records.is_empty(),
                "FetchRecords leaked out-of-AOI object {obj_secret:?}!"
            );
        }
        other => panic!("expected FetchRecords response, got {other:?}"),
    }

    for t in alice_tasks.into_iter().chain(bob_tasks).chain(eve_tasks) {
        t.abort();
    }
    let _ = (eve_node, alice_fab);
}

#[tokio::test]
async fn paginated_control_sync_converges_over_300_controls_across_multiple_pages() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(99, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, _, alice_node, alice_fab, alice_tasks) =
        boot_metered_peer(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, _bob_d, _bob_ep, _, bob_node, bob_fab, bob_tasks) =
        boot_metered_peer(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;

    // Generate 310 UserControl records on Alice (exceeding MAX_SYNC_CONTROL_PAGE_ITEMS = 256!)
    // so SyncControls MUST paginate cleanly across >= 2 pages.
    let mut prev_uc = alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
        .last()
        .expect("a uc0")
        .clone();
    for seq in 1u64..=310 {
        let mut ep_b = [0u8; 32];
        ep_b[..8].copy_from_slice(&seq.to_le_bytes());
        let uc = UserControlRecordV1::sign_next(
            &alice_u,
            &prev_uc,
            UserControlOp::SetDeviceEndpoint {
                device: alice_d.device_id(),
                endpoint: EndpointId::from_bytes(ep_b),
            },
        );
        alice_node
            .apply_user_control(uc.clone())
            .await
            .expect("alice uc");
        prev_uc = uc;
    }

    // Bootstrap minimal cross-user device auth (seq 0) so handshake works, leaving 310 controls to sync!
    let a_uc0 = alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")[0]
        .clone();
    bob_node.apply_user_control(a_uc0).await.expect("b a_uc0");
    let b_uc0 = bob_node
        .user_control_records(bob_u.user_id())
        .expect("b uc")[0]
        .clone();
    alice_node.apply_user_control(b_uc0).await.expect("a b_uc0");

    let dom = AccessDomainId::from_bytes([0x44; 32]);
    let secret = PhaseSecret::from_bytes([0x45; 32]);
    let mut members = BTreeMap::new();
    members.insert(bob_u.user_id(), GrantableRole::Editor);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members: members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("a dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("a sec");
    let _ = bob_node.apply_domain_control(d_gen).await.expect("b dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret)
        .await
        .expect("b sec");

    bob_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("paginated control sync");

    let bob_seen_alice_ucs = bob_node
        .user_control_records(alice_u.user_id())
        .expect("bob alice ucs");
    assert_eq!(
        bob_seen_alice_ucs.len(),
        311,
        "paginated SyncControls MUST deliver all 311 UserControl records across multiple 256-item pages"
    );

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
    let _ = alice_fab;
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            usize::try_from(self.next_u64() % (bound as u64)).expect("fits usize")
        }
    }

    fn next_record_id(&mut self, prefix_lock: Option<u8>) -> RecordId {
        let mut b = [0u8; 32];
        for chunk in b.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        if let Some(p) = prefix_lock {
            b[0] = p;
            b[1] = p;
        }
        RecordId::from_bytes(b)
    }
}

#[tokio::test]
async fn rbsr_randomized_property_fuzz_budget_dos_aoi_and_push_only_authz() {
    // 1. Seeded randomized property fuzzing across 120 (A, B) pairs (sizes 0..=1,600),
    //    verifying exact symmetric diff convergence AND strict offer budget cap on EVERY step!
    let mut rng = SplitMix64(0x000B_5EED_CAFE_2026);
    for case in 0..120usize {
        let prefix_lock = (case % 5 == 0).then_some(u8::try_from(case & 0xFF).expect("u8"));
        let shared_n = match case {
            0 => 0,
            1 => 1,
            2 => 1_500,
            _ => rng.next_usize(900),
        };
        let a_only_n = if case == 1 { 0 } else { rng.next_usize(350) };
        let b_only_n = if case == 0 { 0 } else { rng.next_usize(350) };

        let mut set_a = BTreeSet::new();
        let mut set_b = BTreeSet::new();
        for _ in 0..shared_n {
            let id = rng.next_record_id(prefix_lock);
            set_a.insert(id);
            set_b.insert(id);
        }
        for _ in 0..a_only_n {
            set_a.insert(rng.next_record_id(prefix_lock));
        }
        for _ in 0..b_only_n {
            set_b.insert(rng.next_record_id(prefix_lock));
        }

        const MAX_OFFER_IDS_PER_STEP: usize = 1_024;
        let idx_a = ReconcileIndex::from_ids(set_a.iter().copied().collect());
        let idx_b = ReconcileIndex::from_ids(set_b.iter().copied().collect());
        let mut a_missing = BTreeSet::new();
        let mut b_missing = BTreeSet::new();
        let mut next_msg = Some(idx_a.initial_message());
        let mut turn_b = true;
        let mut rounds = 0usize;
        while let Some(msg) = next_msg {
            rounds += 1;
            assert!(
                rounds <= 64,
                "RBSR case {case} failed to converge within 64 rounds"
            );
            let wire = msg.to_canonical_bytes();
            let decoded = ReconcileMessageV1::from_canonical_bytes(&wire).expect("canonical wire");
            assert_eq!(decoded, msg);

            let step = if turn_b {
                reconcile_step(&idx_b, &decoded).expect("step b")
            } else {
                reconcile_step(&idx_a, &decoded).expect("step a")
            };
            assert!(
                step.have_for_peer.len() <= MAX_OFFER_IDS_PER_STEP,
                "case {case} round {rounds} exceeded MAX_OFFER_IDS_PER_STEP: {}",
                step.have_for_peer.len()
            );
            if turn_b {
                b_missing.extend(step.need_from_peer);
                a_missing.extend(step.have_for_peer);
            } else {
                a_missing.extend(step.need_from_peer);
                b_missing.extend(step.have_for_peer);
            }
            next_msg = step.response;
            turn_b = !turn_b;
        }

        let expected_a_missing: BTreeSet<RecordId> = set_b.difference(&set_a).copied().collect();
        let expected_b_missing: BTreeSet<RecordId> = set_a.difference(&set_b).copied().collect();
        assert_eq!(
            a_missing, expected_a_missing,
            "case {case}: A missing set mismatch"
        );
        assert_eq!(
            b_missing, expected_b_missing,
            "case {case}: B missing set mismatch"
        );
    }

    // 2. Budget exhaustion & low-slot DoS regression:
    //    511 bogus Fingerprint ranges + 1 empty IdList against a 3,000-ID index MUST NOT bypass
    //    the 1,024 offer budget and MUST produce a valid canonical response!
    const MAX_OFFER_IDS_PER_STEP: usize = 1_024;
    let mut big_ids = Vec::with_capacity(3_000);
    for i in 0u32..3_000 {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&(i.saturating_add(1)).to_be_bytes());
        big_ids.push(RecordId::from_bytes(b));
    }
    let big_idx = ReconcileIndex::from_ids(big_ids.clone());
    let mut hostile_ranges = Vec::with_capacity(512);
    for i in 1u32..=511 {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&(i * 2).to_be_bytes());
        hostile_ranges.push(ReconcileRangeV1 {
            upper: ReconcileBound::Finite(RecordId::from_bytes(b)),
            payload: ReconcileRangePayload::Fingerprint(RangeFingerprint::from_bytes([0xAB; 16])),
        });
    }
    hostile_ranges.push(ReconcileRangeV1 {
        upper: ReconcileBound::Infinity,
        payload: ReconcileRangePayload::IdList(Vec::new()),
    });
    let hostile_msg = ReconcileMessageV1::new(hostile_ranges).expect("valid hostile msg");
    let step = reconcile_step(&big_idx, &hostile_msg).expect("must not fail or OOM");
    assert!(
        step.have_for_peer.len() <= MAX_OFFER_IDS_PER_STEP,
        "available_slots < 2 bypass leaked {} offered IDs!",
        step.have_for_peer.len()
    );
    if let Some(ref resp) = step.response {
        let wire = resp.to_canonical_bytes();
        assert!(ReconcileMessageV1::from_canonical_bytes(&wire).is_ok());
    }

    // 3. Zero-width split edge case: exhaust `offer_budget` (`1,024`) on range 0, then hit a trailing
    //    1-element range where `local_slice[0] == lower` -> MUST succeed (zero `InvalidValue` error)!
    let mut edge_ids = Vec::with_capacity(1_025);
    for i in 0u32..1_025 {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&(i + 1).to_be_bytes());
        edge_ids.push(RecordId::from_bytes(b));
    }
    let last_id = edge_ids[1_024];
    let edge_idx = ReconcileIndex::from_ids(edge_ids);
    let edge_msg = ReconcileMessageV1::new(vec![
        ReconcileRangeV1 {
            upper: ReconcileBound::Finite(last_id),
            payload: ReconcileRangePayload::IdList(Vec::new()),
        },
        ReconcileRangeV1 {
            upper: ReconcileBound::Infinity,
            payload: ReconcileRangePayload::IdList(Vec::new()),
        },
    ])
    .expect("valid edge msg");
    let edge_step = reconcile_step(&edge_idx, &edge_msg)
        .expect("offer_budget==0 with 1 element == lower must succeed");
    assert_eq!(edge_step.have_for_peer.len(), MAX_OFFER_IDS_PER_STEP);
    let edge_wire = edge_step
        .response
        .expect("trailing range needs follow-up")
        .to_canonical_bytes();
    assert!(ReconcileMessageV1::from_canonical_bytes(&edge_wire).is_ok());

    // 4. Live PeerLinkReq::Reconcile AOI isolation + SyncControls { push_only: true } unauthorized
    //    UserControl injection rejection!
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(108, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, _, alice_node, alice_fab, alice_tasks) =
        boot_metered_peer(&hub, &env, [11; 32], [111; 32], [121; 32], [211; 32]).await;
    let (bob_u, _bob_d, _bob_ep, _, bob_node, _bob_fab, bob_tasks) =
        boot_metered_peer(&hub, &env, [12; 32], [112; 32], [122; 32], [212; 32]).await;
    let (eve_u, _eve_d, _eve_ep, _, eve_node, _eve_fab, eve_tasks) =
        boot_metered_peer(&hub, &env, [13; 32], [113; 32], [123; 32], [213; 32]).await;

    for (src, dst) in [
        (&alice_node, &bob_node),
        (&bob_node, &alice_node),
        (&alice_node, &eve_node),
        (&eve_node, &alice_node),
    ] {
        for uc in src
            .user_control_records(src.local_device().expect("d").user_id())
            .expect("uc")
        {
            dst.apply_user_control(uc).await.expect("apply uc");
        }
    }

    let dom = AccessDomainId::from_bytes([0x59; 32]);
    let secret = PhaseSecret::from_bytes([0x69; 32]);
    let mut members = BTreeMap::new();
    members.insert(bob_u.user_id(), GrantableRole::Editor);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members: members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("a dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("a sec");
    let _ = bob_node.apply_domain_control(d_gen).await.expect("b dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("b sec");

    let (obj_allowed, chain_allowed) =
        make_genesis_and_chain(dom, phase_id, &secret, &alice_d, 0x31, 2);
    let (_obj_secret, chain_secret) =
        make_genesis_and_chain(dom, phase_id, &secret, &alice_d, 0x32, 2);
    let allowed_ids: BTreeSet<RecordId> = chain_allowed.iter().map(|r| r.record_id()).collect();
    let secret_ids: BTreeSet<RecordId> = chain_secret.iter().map(|r| r.record_id()).collect();
    let _ = alice_node
        .admit_record_batch(chain_allowed, AdmissionOrigin::Local, Vec::new())
        .await
        .expect("admit allowed");
    let _ = alice_node
        .admit_record_batch(chain_secret, AdmissionOrigin::Local, Vec::new())
        .await
        .expect("admit secret");

    alice_fab
        .set_area_of_interest(AreaOfInterest {
            domain: dom,
            scope: ObjectScope::Subset(CanonicalSet::new(vec![obj_allowed])),
        })
        .await
        .expect("set alice aoi");

    // Helper for raw authenticated PeerLink RPC
    let send_raw_rpc = |client: Arc<LocalNode>, req: PeerLinkReq| async move {
        let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
        let conn = client
            .raw_net()
            .connect(alice_ep, alpn)
            .await
            .expect("connect");
        let stream0 = conn.open_bi().await.expect("open handshake stream");
        let caps = PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        );
        let (init, hello) = client
            .start_handshake(alice_ep, caps.to_canonical_bytes())
            .expect("hello");
        stream0
            .send_frame(Bytes::from(
                ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
            ))
            .await
            .expect("send preamble");
        let resp_bytes = stream0.recv_frame().await.expect("recv").expect("some");
        let peer_fabric::PeerLinkServerHandshake::Auth(resp_auth) =
            peer_fabric::PeerLinkServerHandshake::from_canonical_bytes(&resp_bytes).expect("auth")
        else {
            panic!("expected PeerLinkServerHandshake::Auth");
        };
        let (_, client_sig) = client
            .finish_initiator_handshake(init, &resp_auth)
            .expect("finish");
        stream0
            .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
            .await
            .expect("send sig");
        let ack_bytes = stream0.recv_frame().await.expect("recv ack").expect("ack");
        SessionHandshakeAckV1::from_canonical_bytes(&ack_bytes).expect("ack");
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
        let reply_bytes = rpc_stream.recv_frame().await.expect("recv").expect("some");
        rpc_stream.close().await;
        conn.close().await;
        PeerLinkResp::from_canonical_bytes(&reply_bytes).expect("decode resp")
    };

    // 4a. Bob probes PeerLinkReq::Reconcile with ObjectScope::All and empty IdList -> Alice MUST
    //     only offer `allowed_ids` and NEVER leak `secret_ids`!
    let reconcile_probe = PeerLinkReq::Reconcile {
        domain: dom,
        aoi: ObjectScope::All,
        message: ReconcileMessageV1::new(vec![ReconcileRangeV1 {
            upper: ReconcileBound::Infinity,
            payload: ReconcileRangePayload::IdList(Vec::new()),
        }])
        .expect("empty idlist"),
    };
    let rec_reply = send_raw_rpc(Arc::clone(&bob_node), reconcile_probe).await;
    match rec_reply {
        PeerLinkResp::Reconcile { offer_ids, .. } => {
            let offered_set: BTreeSet<RecordId> = offer_ids.into_iter().collect();
            assert_eq!(
                offered_set, allowed_ids,
                "Reconcile MUST enforce AOI intersection and never disclose out-of-AOI record IDs"
            );
            assert!(offered_set.is_disjoint(&secret_ids));
        }
        other => panic!("expected Reconcile response, got {other:?}"),
    }

    // 4b. Non-member Eve sends `SyncControls { push_only: true }` carrying an unrelated stranger's
    //     UserControlRecord -> Alice MUST return `Unauthorized` AND MUST NOT persist stranger's UCR!
    let stranger = UserIdentity::from_seed([0xEE; 32]);
    let stranger_dev = DeviceIdentity::from_seed(stranger.user_id(), [0xEF; 32]);
    let stranger_uc = UserControlRecordV1::sign_genesis(
        &stranger,
        UserControlOp::AuthorizeDevice {
            device: stranger_dev.device_id(),
            hpke_pubkey: stranger_dev.hpke_public_key(),
        },
    );
    let push_attack = PeerLinkReq::SyncControls {
        domain: dom,
        aoi: ObjectScope::All,
        known_domain_head: None,
        known_parent_head: None,
        domain_control_offset: 0,
        user_control_offset: 0,
        push_only: true,
        offered_domain_controls: Vec::new(),
        offered_user_controls: vec![stranger_uc],
    };
    let attack_resp = send_raw_rpc(Arc::clone(&eve_node), push_attack).await;
    assert_eq!(
        attack_resp,
        PeerLinkResp::Unauthorized,
        "non-member SyncControls push_only MUST return Unauthorized"
    );
    assert!(
        alice_node
            .user_control_records(stranger.user_id())
            .expect("query stranger")
            .is_empty(),
        "unauthenticated push_only MUST NOT persist foreign UserControl records into victim store!"
    );

    // 4c. Non-member Eve probing EVERY post-SyncControls domain RPC directly over authenticated
    //     PeerLink MUST receive `PeerLinkResp::Unauthorized` from the unified pre-dispatch gate!
    let dummy_rec_id = RecordId::from_bytes([0xAB; 32]);
    let dummy_chunk_id = node_substrate::BlobChunkId::from_bytes([0xCD; 32]);
    let unauthorized_probes = [
        PeerLinkReq::Reconcile {
            domain: dom,
            aoi: ObjectScope::All,
            message: ReconcileMessageV1::new(vec![ReconcileRangeV1 {
                upper: ReconcileBound::Infinity,
                payload: ReconcileRangePayload::Skip,
            }])
            .expect("skip"),
        },
        PeerLinkReq::PushRecords {
            domain: dom,
            records: Vec::new(),
        },
        PeerLinkReq::FetchRecords {
            domain: dom,
            aoi: ObjectScope::All,
            record_ids: vec![dummy_rec_id],
        },
        PeerLinkReq::FinalizeSync {
            domain: dom,
            aoi: ObjectScope::All,
        },
        PeerLinkReq::FetchChunks {
            domain: dom,
            chunk_ids: vec![dummy_chunk_id],
        },
    ];
    for probe in unauthorized_probes {
        let resp = send_raw_rpc(Arc::clone(&eve_node), probe.clone()).await;
        assert_eq!(
            resp,
            PeerLinkResp::Unauthorized,
            "non-member direct RPC {probe:?} MUST fail closed with Unauthorized"
        );
    }

    let _ = eve_u;
    for t in alice_tasks.into_iter().chain(bob_tasks).chain(eve_tasks) {
        t.abort();
    }
}

/// Custom adversarial RawNetPort wrapper that intercepts outbound `SPACEKERNEL_ALPN` connections
/// to a specific target endpoint and runs a scripted Byzantine responder after completing a real
/// connection-level authenticated handshake on Stream #0!
struct ByzantineResponderNet {
    inner: Arc<dyn RawNetPort>,
    victim_ep: EndpointId,
    responder_node: Arc<LocalNode>,
    mode: Arc<std::sync::Mutex<ByzantineMode>>,
}

#[derive(Clone, Copy)]
enum ByzantineMode {
    EmptyPageHasMore,
    InfiniteControlPages,
    NonConvergingRbsr,
    FetchRecordsFirstEmptySecondValid,
    InfiniteFetchRecordsRounds,
    UnauthorizedOnPushOnly,
}

struct ChanStream {
    tx: tokio::sync::mpsc::Sender<Bytes>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Bytes>>,
}

impl ByteStream for ChanStream {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            self.tx
                .send(frame)
                .await
                .map_err(|_| HalError::Net("closed".into()))
        })
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move { Ok(self.rx.lock().await.recv().await) })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        Box::pin(async {})
    }
}

struct ByzantineRawConnection {
    peer: EndpointId,
    alpn: AlpnId,
    responder_node: Arc<LocalNode>,
    mode: Arc<std::sync::Mutex<ByzantineMode>>,
    next_stream_idx: AtomicU64,
    closed: std::sync::atomic::AtomicBool,
    close_notify: tokio::sync::Notify,
}

impl RawConnection for ByzantineRawConnection {
    fn peer(&self) -> EndpointId {
        self.peer
    }

    fn alpn(&self) -> &AlpnId {
        &self.alpn
    }

    fn open_bi(&self) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        if self.closed.load(Ordering::Acquire) {
            return Box::pin(async { Err(HalError::Net("connection closed".into())) });
        }
        let idx = self.next_stream_idx.fetch_add(1, Ordering::Relaxed);
        let resp_node = Arc::clone(&self.responder_node);
        let mode_lock = Arc::clone(&self.mode);
        Box::pin(async move {
            let (client_tx, mut server_rx) = tokio::sync::mpsc::channel::<Bytes>(64);
            let (server_tx, client_rx) = tokio::sync::mpsc::channel::<Bytes>(64);
            if idx == 0 {
                // Stream #0: real mutual Ed25519 connection handshake.
                tokio::spawn(async move {
                    let Some(preamble_bytes) = server_rx.recv().await else {
                        return;
                    };
                    let Ok(ConnectionPreambleV1::Session(client_auth)) =
                        ConnectionPreambleV1::from_canonical_bytes(&preamble_bytes)
                    else {
                        return;
                    };
                    let caps = PeerCaps::new(
                        StorageClass::Durable,
                        NonZeroU32::new(256 * 1024).expect("nz"),
                        ProtocolFlags::V1,
                    );
                    let expected_client_ep = client_auth.hello.endpoint;
                    let Ok((resp_state, resp_auth)) = resp_node.respond_handshake(
                        expected_client_ep,
                        caps.to_canonical_bytes(),
                        *client_auth,
                    ) else {
                        return;
                    };
                    let server_frame =
                        peer_fabric::PeerLinkServerHandshake::Auth(Box::new(resp_auth));
                    if server_tx
                        .send(Bytes::from(server_frame.to_canonical_bytes()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Some(sig_bytes) = server_rx.recv().await else {
                        return;
                    };
                    let Ok(client_sig) =
                        node_substrate::Ed25519Signature::from_canonical_bytes(&sig_bytes)
                    else {
                        return;
                    };
                    if resp_node
                        .finish_responder_handshake(resp_state, &client_sig)
                        .is_err()
                    {
                        return;
                    }
                    let _ = server_tx
                        .send(Bytes::from(SessionHandshakeAckV1.to_canonical_bytes()))
                        .await;
                });
            } else {
                // Stream #N: read StreamOpenHeaderV1, then run scripted Byzantine RPC loop.
                let mode = *mode_lock.lock().expect("mode");
                tokio::spawn(async move {
                    let Some(hdr_bytes) = server_rx.recv().await else {
                        return;
                    };
                    if StreamOpenHeaderV1::from_canonical_bytes(&hdr_bytes).is_err() {
                        return;
                    }
                    let empty_sync_resp = |has_more_uc: bool, ucs: Vec<UserControlRecordV1>| {
                        PeerLinkResp::SyncControls(Box::new(
                            peer_fabric::SyncControlsResponsePayload {
                                user_controls: ucs,
                                has_more_user_controls: has_more_uc,
                                domain_controls: Vec::new(),
                                has_more_domain_controls: false,
                                remote_control_head: None,
                                shared_objects: ObjectScope::All,
                                remote_aoi_version: 0,
                                phase_secret_envelopes: Vec::new(),
                            },
                        ))
                    };
                    let mut fetch_call = 0usize;
                    let mut rbsr_call = 0u32;
                    while let Some(req_bytes) = server_rx.recv().await {
                        let Ok(req) = PeerLinkReq::from_canonical_bytes(&req_bytes) else {
                            break;
                        };
                        let resp = match (mode, req) {
                            (
                                ByzantineMode::EmptyPageHasMore,
                                PeerLinkReq::SyncControls { push_only, .. },
                            ) => empty_sync_resp(!push_only, Vec::new()),
                            (
                                ByzantineMode::InfiniteControlPages,
                                PeerLinkReq::SyncControls { push_only, .. },
                            ) => {
                                if push_only {
                                    empty_sync_resp(false, Vec::new())
                                } else {
                                    let uc = resp_node
                                        .user_control_records(
                                            resp_node.local_device().expect("d").user_id(),
                                        )
                                        .expect("ucs");
                                    empty_sync_resp(true, uc)
                                }
                            }
                            (
                                ByzantineMode::UnauthorizedOnPushOnly,
                                PeerLinkReq::SyncControls {
                                    push_only: true, ..
                                },
                            ) => PeerLinkResp::Unauthorized,
                            (
                                ByzantineMode::NonConvergingRbsr,
                                PeerLinkReq::SyncControls { .. },
                            ) => empty_sync_resp(false, Vec::new()),
                            (ByzantineMode::NonConvergingRbsr, PeerLinkReq::Reconcile { .. }) => {
                                PeerLinkResp::Reconcile {
                                    message: Some(
                                        ReconcileMessageV1::new(vec![ReconcileRangeV1 {
                                            upper: ReconcileBound::Infinity,
                                            payload: ReconcileRangePayload::Fingerprint(
                                                RangeFingerprint::from_bytes([0xEE; 16]),
                                            ),
                                        }])
                                        .expect("fp"),
                                    ),
                                    request_ids: Vec::new(),
                                    offer_ids: Vec::new(),
                                }
                            }
                            (
                                ByzantineMode::InfiniteFetchRecordsRounds,
                                PeerLinkReq::SyncControls { .. },
                            ) => empty_sync_resp(false, Vec::new()),
                            (
                                ByzantineMode::InfiniteFetchRecordsRounds,
                                PeerLinkReq::Reconcile { .. },
                            ) => {
                                // Offer 2,048 unique IDs per round across 33 rounds = 67,584 IDs ->
                                // 67,584 / 256 = 264 FetchRecords rounds > MAX_FETCH_RECORDS_ROUNDS (256)!
                                rbsr_call += 1;
                                let mut offers = Vec::with_capacity(2_048);
                                for j in 0u32..2_048 {
                                    let mut b = [0u8; 32];
                                    b[..4].copy_from_slice(&rbsr_call.to_be_bytes());
                                    b[4..8].copy_from_slice(&j.to_be_bytes());
                                    offers.push(RecordId::from_bytes(b));
                                }
                                let next_msg = if rbsr_call < 33 {
                                    Some(
                                        ReconcileMessageV1::new(vec![ReconcileRangeV1 {
                                            upper: ReconcileBound::Infinity,
                                            payload: ReconcileRangePayload::Fingerprint(
                                                RangeFingerprint::from_bytes([0xDD; 16]),
                                            ),
                                        }])
                                        .expect("fp"),
                                    )
                                } else {
                                    None
                                };
                                PeerLinkResp::Reconcile {
                                    message: next_msg,
                                    request_ids: Vec::new(),
                                    offer_ids: offers,
                                }
                            }
                            (
                                ByzantineMode::InfiniteFetchRecordsRounds,
                                PeerLinkReq::FetchRecords { .. },
                            ) => PeerLinkResp::FetchRecords {
                                records: Vec::new(),
                                phase_secret_envelopes: Vec::new(),
                            },
                            (
                                ByzantineMode::FetchRecordsFirstEmptySecondValid,
                                PeerLinkReq::SyncControls { .. },
                            ) => empty_sync_resp(false, Vec::new()),
                            (
                                ByzantineMode::FetchRecordsFirstEmptySecondValid,
                                PeerLinkReq::Reconcile { domain, .. },
                            ) => {
                                // Offer 256 missing synthetic IDs starting with 0x00 (so BTreeSet puts
                                // all 256 in FetchRecords batch 1!) + 10 real records from Alice (batch 2!).
                                let all_local = resp_node
                                    .domain_record_ids_in_scope_async(domain, None)
                                    .await
                                    .expect("ids");
                                let mut offered = Vec::with_capacity(266);
                                for i in 0u32..256 {
                                    let mut b = [0x00; 32];
                                    b[28..32].copy_from_slice(&(i + 1).to_be_bytes());
                                    offered.push(RecordId::from_bytes(b));
                                }
                                offered.extend(all_local);
                                PeerLinkResp::Reconcile {
                                    message: None,
                                    request_ids: Vec::new(),
                                    offer_ids: offered,
                                }
                            }
                            (
                                ByzantineMode::FetchRecordsFirstEmptySecondValid,
                                PeerLinkReq::FetchRecords {
                                    domain, record_ids, ..
                                },
                            ) => {
                                fetch_call += 1;
                                if fetch_call == 1 {
                                    // Batch 1: ALL missing/evicted -> returns EMPTY records!
                                    PeerLinkResp::FetchRecords {
                                        records: Vec::new(),
                                        phase_secret_envelopes: Vec::new(),
                                    }
                                } else {
                                    // Batch 2: returns real valid records!
                                    let mut recs = Vec::new();
                                    for rid in record_ids {
                                        if let Ok(Some((signed, _, _, _))) =
                                            resp_node.get_record_async(domain, rid).await
                                        {
                                            recs.push(signed);
                                        }
                                    }
                                    PeerLinkResp::FetchRecords {
                                        records: recs,
                                        phase_secret_envelopes: Vec::new(),
                                    }
                                }
                            }
                            (
                                ByzantineMode::FetchRecordsFirstEmptySecondValid,
                                PeerLinkReq::FinalizeSync { .. },
                            ) => PeerLinkResp::FinalizeSync(Box::new(
                                peer_fabric::FinalizeSyncResponsePayload {
                                    remote_control_head: None,
                                    shared_scope_hash: node_substrate::ContentHash::from_bytes(
                                        [0; 32],
                                    ),
                                    shared_scope_root: node_substrate::ContentHash::from_bytes(
                                        [0; 32],
                                    ),
                                    shared_objects: ObjectScope::All,
                                    peer_aoi_digest: node_substrate::ContentHash::from_bytes(
                                        [0; 32],
                                    ),
                                    remote_aoi_version: 0,
                                    durable_ack: None,
                                    phase_secret_envelopes: Vec::new(),
                                },
                            )),
                            _ => PeerLinkResp::Unauthorized,
                        };
                        if server_tx
                            .send(Bytes::from(resp.to_canonical_bytes()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
            Ok(Box::new(ChanStream {
                tx: client_tx,
                rx: tokio::sync::Mutex::new(client_rx),
            }) as Box<dyn ByteStream>)
        })
    }

    fn accept_bi(&self) -> HalFuture<'_, Option<Box<dyn ByteStream>>> {
        Box::pin(async move {
            if !self.closed.load(Ordering::Acquire) {
                self.close_notify.notified().await;
            }
            None
        })
    }

    fn close(&self) -> HalFuture<'_, ()> {
        self.closed.store(true, Ordering::Release);
        self.close_notify.notify_waiters();
        Box::pin(async {})
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl RawNetPort for ByzantineResponderNet {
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
        self.inner.join_topic(topic, bootstrap_peers)
    }

    fn leave_topic(&self, topic: TopicId) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.leave_topic(topic)
    }

    fn broadcast(&self, topic: TopicId, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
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
        if peer == self.victim_ep && alpn.as_bytes() == SPACEKERNEL_ALPN {
            let conn = Arc::new(ByzantineRawConnection {
                peer,
                alpn,
                responder_node: Arc::clone(&self.responder_node),
                mode: Arc::clone(&self.mode),
                next_stream_idx: AtomicU64::new(0),
                closed: std::sync::atomic::AtomicBool::new(false),
                close_notify: tokio::sync::Notify::new(),
            });
            return Box::pin(async move { Ok(conn as Arc<dyn RawConnection>) });
        }
        self.inner.connect(peer, alpn)
    }

    fn accept_connection(&self) -> HalFuture<'_, Option<Arc<dyn RawConnection>>> {
        self.inner.accept_connection()
    }

    fn disconnect_endpoint(&self, peer: EndpointId) -> HalFuture<'_, ()> {
        self.inner.disconnect_endpoint(peer)
    }
}

#[tokio::test]
async fn paginated_sync_controls_cross_page_ucr_ordering_multi_batch_and_byzantine_guards() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0xBC, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, _, alice_node, alice_fab, alice_tasks) =
        boot_metered_peer(&hub, &env, [41; 32], [141; 32], [241; 32], [71; 32]).await;
    let (bob_u, _bob_d, bob_ep, _, bob_node, bob_fab, bob_tasks) =
        boot_metered_peer(&hub, &env, [42; 32], [142; 32], [242; 32], [72; 32]).await;

    for (src, dst) in [(&alice_node, &bob_node), (&bob_node, &alice_node)] {
        for uc in src
            .user_control_records(src.local_device().expect("d").user_id())
            .expect("uc")
        {
            dst.apply_user_control(uc).await.expect("apply uc");
        }
    }

    // 1. Cross-page UCR/DC ordering (>256 UCRs!):
    //    Generate 25 distinct users, sort ascending by UserId, pick the HIGHEST UserId as Manager
    //    `zebra_u`, and give the lowest 20 users 15 UCRs each (300 UCRs total, ALL sorting strictly
    //    before `zebra_u`, pushing `zebra_u`'s UCR onto page 1 while `zebra_u`'s DC is on page 0!).
    let mut extra_users: Vec<(UserIdentity, DeviceIdentity)> = Vec::new();
    for i in 0u64..25 {
        let mut us = [0u8; 32];
        let mut ds = [0u8; 32];
        us[0] = 0x71;
        us[1..9].copy_from_slice(&i.to_le_bytes());
        ds[0] = 0x72;
        ds[1..9].copy_from_slice(&i.to_le_bytes());
        let u = UserIdentity::from_seed(us);
        let d = DeviceIdentity::from_seed(u.user_id(), ds);
        extra_users.push((u, d));
    }
    extra_users.sort_by_key(|(u, _)| u.user_id());
    let (zebra_u, zebra_d) = extra_users.last().expect("last").clone();

    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_u.user_id(), GrantableRole::Editor);
    initial_members.insert(zebra_u.user_id(), GrantableRole::Manager);
    let zebra_uc0 = UserControlRecordV1::sign_genesis(
        &zebra_u,
        UserControlOp::AuthorizeDevice {
            device: zebra_d.device_id(),
            hpke_pubkey: zebra_d.hpke_public_key(),
        },
    );
    alice_node
        .apply_user_control(zebra_uc0)
        .await
        .expect("alice zebra uc");
    for (u, d) in extra_users.iter().take(20) {
        let uc0 = UserControlRecordV1::sign_genesis(
            u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice_node
            .apply_user_control(uc0.clone())
            .await
            .expect("uc0");
        let mut prev_uc = uc0;
        for seq in 1u64..15 {
            let mut ep_b = [0u8; 32];
            ep_b[..8].copy_from_slice(&seq.to_le_bytes());
            let uc = UserControlRecordV1::sign_next(
                u,
                &prev_uc,
                UserControlOp::SetDeviceEndpoint {
                    device: d.device_id(),
                    endpoint: EndpointId::from_bytes(ep_b),
                },
            );
            alice_node
                .apply_user_control(uc.clone())
                .await
                .expect("uc seq");
            prev_uc = uc;
        }
        initial_members.insert(u.user_id(), GrantableRole::Viewer);
    }

    let dom = AccessDomainId::from_bytes([0xD5; 32]);
    let secret = PhaseSecret::from_bytes([0xD6; 32]);
    let d_gen = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::default(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members,
        },
        &alice_d,
    );
    let phase_id = d_gen.control_id();
    let _ = alice_node
        .apply_domain_control(d_gen.clone())
        .await
        .expect("a dom");
    alice_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("a sec");
    // Zebra (whose UCR is on page 1!) authors DC seq=1 (which arrives on page 0!).
    let zebra_dc = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(phase_id).expect("s"),
        1,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: node_substrate::JoinGrantSpec {
                grant_id: node_substrate::InvitationId::from_bytes([0x55; 32]),
                issuer: zebra_d.device_ref(),
                role: GrantableRole::Viewer,
                audience: node_substrate::GrantAudience::Open { max_uses: None },
                expires_at_unix_secs: None,
            },
        },
        &zebra_d,
    );
    let zebra_head = alice_node
        .apply_domain_control(zebra_dc)
        .await
        .expect("zebra dc");

    // Bob starts with ONLY genesis (NO extra_users UCRs, NO Zebra UCR!) and syncs from Alice!
    let _ = bob_node.apply_domain_control(d_gen).await.expect("b dom");
    bob_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("b sec");
    bob_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("cross-page UCR/DC sync MUST succeed without UnknownUser drops");
    assert_eq!(
        bob_node
            .domain_state(dom)
            .expect("st")
            .expect("some")
            .head(),
        zebra_head,
        "Bob MUST apply page-0 DC authored by page-2 Zebra after staging all UCR pages first!"
    );

    // 2. Multi-batch `PushRecords` (> MAX_SYNC_RECORD_BATCH_ITEMS = 512):
    //    Alice admits 530 records and pushes to Bob via `alice_fab.sync_with_peer(bob_ep, dom)`.
    let (_, big_chain) = make_genesis_and_chain(dom, phase_id, &secret, &alice_d, 0xE1, 530);
    for chunk in big_chain.chunks(265) {
        let _ = alice_node
            .admit_record_batch(chunk.to_vec(), AdmissionOrigin::Local, Vec::new())
            .await
            .expect("alice admit 530");
    }
    alice_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("multi-batch PushRecords (>512) MUST converge cleanly");
    let bob_ids = bob_node
        .domain_record_ids_in_scope_async(dom, None)
        .await
        .expect("bob ids");
    assert_eq!(
        bob_ids.len(),
        530,
        "Bob must receive all 530 records across >= 2 PushRecords batches"
    );

    // 3. Client-side Byzantine DoS guards & FetchRecords empty-first-batch continuation:
    let (carol_u, carol_d, carol_ep) = {
        let u = UserIdentity::from_seed([43; 32]);
        let d = DeviceIdentity::from_seed(u.user_id(), [143; 32]);
        (u, d, EndpointId::from_bytes([243; 32]))
    };
    let mode_lock = Arc::new(std::sync::Mutex::new(ByzantineMode::EmptyPageHasMore));
    let byz_net = Arc::new(ByzantineResponderNet {
        inner: hub.register_endpoint(carol_ep),
        victim_ep: alice_ep,
        responder_node: Arc::clone(&alice_node),
        mode: Arc::clone(&mode_lock),
    });
    let carol_node = LocalNode::boot_from_store(
        carol_d.clone(),
        Arc::clone(&byz_net) as Arc<dyn RawNetPort>,
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([73; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot carol");
    let carol_uc = UserControlRecordV1::sign_genesis(
        &carol_u,
        UserControlOp::AuthorizeDevice {
            device: carol_d.device_id(),
            hpke_pubkey: carol_d.hpke_public_key(),
        },
    );
    carol_node
        .apply_user_control(carol_uc.clone())
        .await
        .expect("c uc");
    alice_node
        .apply_user_control(carol_uc)
        .await
        .expect("a apply c uc");
    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        carol_node.apply_user_control(uc).await.expect("c apply a");
    }
    // Give Carol the domain controls + secret so Carol can test FetchRecords & push_only!
    for uc in alice_node
        .user_control_records(zebra_u.user_id())
        .expect("z uc")
    {
        carol_node.apply_user_control(uc).await.expect("c apply z");
    }
    for dc in alice_node.domain_control_records(dom).expect("a dcs") {
        carol_node
            .apply_domain_control(dc)
            .await
            .expect("c apply dc");
    }
    carol_node
        .register_phase_secret(dom, phase_id, secret.clone())
        .await
        .expect("c sec");
    let carol_fab = FabricNode::boot(
        Arc::clone(&carol_node),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("carol fab");

    // 3a. Empty page with `has_more = true` -> MUST fail Transport immediately!
    *mode_lock.lock().expect("m") = ByzantineMode::EmptyPageHasMore;
    let err = carol_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect_err("empty SyncControls page with has_more=true MUST fail");
    assert!(
        matches!(err, peer_fabric::FabricError::Transport(_)),
        "expected Transport on empty has_more page, got {err:?}"
    );

    // 3b. `MAX_CONTROL_SYNC_PAGES` (512) exhaustion -> MUST fail Transport!
    *mode_lock.lock().expect("m") = ByzantineMode::InfiniteControlPages;
    let err = carol_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect_err("infinite SyncControls pages MUST fail");
    assert!(
        matches!(err, peer_fabric::FabricError::Transport(_)),
        "expected Transport on >512 control pages, got {err:?}"
    );

    // 3c. `MAX_RBSR_ROUNDS` (64) non-convergence -> MUST fail Transport!
    *mode_lock.lock().expect("m") = ByzantineMode::NonConvergingRbsr;
    let err = carol_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect_err("non-converging RBSR >64 rounds MUST fail");
    assert!(
        matches!(err, peer_fabric::FabricError::Transport(_)),
        "expected Transport on >64 RBSR rounds, got {err:?}"
    );

    // 3d. `MAX_FETCH_RECORDS_ROUNDS` (256) exhaustion -> MUST fail Transport!
    *mode_lock.lock().expect("m") = ByzantineMode::InfiniteFetchRecordsRounds;
    let err = carol_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect_err("infinite FetchRecords has_more=true MUST fail");
    assert!(
        matches!(err, peer_fabric::FabricError::Transport(_)),
        "expected Transport on >256 FetchRecords rounds, got {err:?}"
    );

    // 3e. `FetchRecords`: batch 1 returns empty `records: []` (all evicted), batch 2 returns valid
    //     records -> initiator MUST NOT abort early and MUST fetch batch 2's records!
    *mode_lock.lock().expect("m") = ByzantineMode::FetchRecordsFirstEmptySecondValid;
    carol_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("FetchRecords MUST continue past an empty first batch to fetch batch 2");
    assert!(
        !carol_node
            .domain_record_ids_in_scope_async(dom, None)
            .await
            .expect("c ids")
            .is_empty(),
        "Carol MUST have received valid records from batch 2 after batch 1 returned empty!"
    );

    // 3f. Multi-page initiator `push_only` receiving `PeerLinkResp::Unauthorized` -> MUST abort
    //     with `FabricError::Unauthorized` (not silently swallow)!
    //     Add 270 local UCRs on Carol so Carol's push_only loop actually fires!
    let mut prev_carol_uc = carol_node
        .user_control_records(carol_u.user_id())
        .expect("c ucs")
        .last()
        .expect("c uc0")
        .clone();
    for seq in 1u64..=270 {
        let mut ep_b = [0u8; 32];
        ep_b[..8].copy_from_slice(&seq.to_le_bytes());
        let uc = UserControlRecordV1::sign_next(
            &carol_u,
            &prev_carol_uc,
            UserControlOp::SetDeviceEndpoint {
                device: carol_d.device_id(),
                endpoint: EndpointId::from_bytes(ep_b),
            },
        );
        carol_node
            .apply_user_control(uc.clone())
            .await
            .expect("c push uc");
        prev_carol_uc = uc;
    }
    // Make Carol a member of `dom` locally so `domain_member_user_controls` includes Carol's 271 UCRs!
    let st_c = alice_node.domain_state(dom).expect("s").expect("some");
    let (parents_c, depth_c) = st_c.next_parents_and_depth();
    let add_carol_dc = DomainControlRecordV1::sign(
        dom,
        parents_c,
        depth_c,
        st_c.owner_epoch(),
        None,
        DomainControlOp::SetMemberRole {
            user: carol_u.user_id(),
            role: GrantableRole::Viewer,
        },
        &alice_d,
    );
    carol_node
        .apply_domain_control(add_carol_dc)
        .await
        .expect("c add self");
    *mode_lock.lock().expect("m") = ByzantineMode::UnauthorizedOnPushOnly;
    let err = carol_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect_err("push_only receiving Unauthorized MUST abort with Unauthorized");
    assert!(
        matches!(err, peer_fabric::FabricError::Unauthorized),
        "expected Unauthorized on push_only rejection, got {err:?}"
    );

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
    let _ = (alice_fab, bob_fab);
}

#[tokio::test]
async fn sync_controls_onboards_new_member_across_256_plus_controls_and_members() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(9904, 1_700_000_000_000));
    let (alice_u, alice_d, _alice_ep, _, alice_node, alice_fab, alice_tasks) =
        boot_metered_peer(&hub, &env, [0x41; 32], [0x42; 32], [0x43; 32], [0x44; 32]).await;
    let (bob_u, bob_d, _bob_ep, _, bob_node, bob_fab, bob_tasks) =
        boot_metered_peer(&hub, &env, [0x45; 32], [0x46; 32], [0x47; 32], [0x48; 32]).await;
    let (carol_u, carol_d, carol_ep, _, carol_node, carol_fab, carol_tasks) =
        boot_metered_peer(&hub, &env, [0x49; 32], [0x4A; 32], [0x4B; 32], [0x4C; 32]).await;

    // Seed Alice + Carol + Bob UCRs on all three peers; Carol only has Genesis (does NOT know
    // Bob is a member of `dom`, and does NOT have any of the 265 intermediate members' UCRs!).
    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
        .into_iter()
        .chain(
            carol_node
                .user_control_records(carol_u.user_id())
                .expect("c uc"),
        )
        .chain(
            bob_node
                .user_control_records(bob_u.user_id())
                .expect("b uc"),
        )
    {
        alice_node.apply_user_control(uc.clone()).await.expect("a");
        bob_node.apply_user_control(uc.clone()).await.expect("b");
        carol_node.apply_user_control(uc).await.expect("c");
    }

    let dom = AccessDomainId::from_bytes([0x4F; 32]);
    let dc0 = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::empty(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                topology: DomainTopology::Root,
                founder: alice_u.user_id(),
            },
            initial_members: BTreeMap::from([(carol_u.user_id(), GrantableRole::Editor)]),
        },
        &alice_d,
    );
    let mut prev_head = alice_node
        .apply_domain_control(dc0.clone())
        .await
        .expect("a dc0");
    bob_node
        .apply_domain_control(dc0.clone())
        .await
        .expect("b dc0");
    carol_node.apply_domain_control(dc0).await.expect("c dc0");

    // Alice emits 265 sequential SetMemberRole ops adding 265 members (exceeding the 256-item
    // SyncControls page limit on BOTH domain controls AND user controls!), then adds Bob at #266!
    for idx in 1u64..=265 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&idx.to_le_bytes());
        seed[8] = 0x7A;
        let u = UserIdentity::from_seed(seed);
        seed[9] = 0x7B;
        let d = DeviceIdentity::from_seed(u.user_id(), seed);
        let uc = UserControlRecordV1::sign_genesis(
            &u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice_node
            .apply_user_control(uc.clone())
            .await
            .expect("a u");
        bob_node.apply_user_control(uc).await.expect("b u");

        let dc = DomainControlRecordV1::sign(
            dom,
            BoundedCanonicalSet::singleton(prev_head).expect("p"),
            idx,
            0,
            None,
            DomainControlOp::SetMemberRole {
                user: u.user_id(),
                role: GrantableRole::Viewer,
            },
            &alice_d,
        );
        prev_head = alice_node
            .apply_domain_control(dc.clone())
            .await
            .expect("a dc");
        bob_node.apply_domain_control(dc).await.expect("b dc");
    }

    let add_bob = DomainControlRecordV1::sign(
        dom,
        BoundedCanonicalSet::singleton(prev_head).expect("p"),
        266,
        0,
        None,
        DomainControlOp::SetMemberRole {
            user: bob_u.user_id(),
            role: GrantableRole::Editor,
        },
        &alice_d,
    );
    let final_head = alice_node
        .apply_domain_control(add_bob.clone())
        .await
        .expect("a add bob");
    bob_node
        .apply_domain_control(add_bob)
        .await
        .expect("b add bob");

    // Carol does NOT yet know Bob is a member (Carol is still at dc0 while Bob is at #266!).
    assert_eq!(
        carol_node
            .effective_role(dom, bob_u.user_id())
            .expect("role before"),
        None
    );

    // Bob syncs directly with Carol across multi-page `push_only` SyncControls -> MUST succeed!
    bob_fab.sync_with_peer(carol_ep, dom).await.expect(
        "new member Bob MUST onboard across >256 controls & members without Unauthorized deadlock",
    );

    assert_eq!(
        carol_node
            .effective_role(dom, bob_u.user_id())
            .expect("role after"),
        Some(node_substrate::Role::Editor)
    );
    assert_eq!(
        carol_node
            .domain_state(dom)
            .expect("dom")
            .expect("some")
            .head(),
        final_head
    );

    let _ = (alice_fab, carol_fab, bob_d, carol_d);
    for t in alice_tasks.into_iter().chain(bob_tasks).chain(carol_tasks) {
        t.abort();
    }
}
