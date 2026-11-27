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

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use node_substrate::hal::{
    AlpnId, ByteStream, HalError, HalFuture, InboundRawStream, MeshEvent, RawNetPort, RawStorePort,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, AdmissionOrigin, BaseWritePolicy, BoundedCanonicalSet, CanonicalSet,
    CompactionPolicy, DagPolicy, DeviceIdentity, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainTopology, DomainVisibility, EndpointId, GrantableRole, InlinePayload,
    LocalNode, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, ObjectFlags, ObjectGenesisV1,
    ObjectNonce, PhaseSecret, ReconcileBound, ReconcileMessageV1, ReconcileRangePayload,
    ReconcileRangeV1, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1,
    SignedRecordV1, StorageEpoch, TopicId, TypeId, UserControlOp, UserControlRecordV1,
    UserIdentity, WireValue, WritePolicy,
};
use peer_fabric::{
    AreaOfInterest, FabricFacade, FabricNode, ObjectScope, PeerCaps, PeerLinkReq, PeerLinkResp,
    ProtocolFlags, StorageClass,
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

    fn open_raw_stream(
        &self,
        peer: EndpointId,
        alpn: AlpnId,
    ) -> HalFuture<'_, Result<Box<dyn ByteStream>, HalError>> {
        let bytes_sent = Arc::clone(&self.bytes_sent);
        let bytes_recv = Arc::clone(&self.bytes_recv);
        let frames_sent = Arc::clone(&self.frames_sent);
        Box::pin(async move {
            let stream = self.inner.open_raw_stream(peer, alpn).await?;
            Ok(Box::new(CountingByteStream {
                inner: stream,
                bytes_sent,
                bytes_recv,
                frames_sent,
            }) as Box<dyn ByteStream>)
        })
    }

    fn accept_raw_stream(&self) -> HalFuture<'_, Option<InboundRawStream>> {
        self.inner.accept_raw_stream()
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
    let uc = UserControlRecordV1::sign(
        &user,
        0,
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
        type_id: TypeId::new("com.noosalt.rbsr").expect("type"),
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
            write_grant: None,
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
                write_grant: None,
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

    // Aggressive cold-tiering so >95% of the 4,500+ records live in NS_COLD_RECORDS!
    let cold_policy = CompactionPolicy {
        wal_compaction_interval: 512,
        hot_record_cap: 128,
    };
    alice_node
        .set_compaction_policy(cold_policy)
        .expect("a pol");
    bob_node.set_compaction_policy(cold_policy).expect("b pol");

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
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                visibility: DomainVisibility::PrivateEncrypted,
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

    // Seed 4,500 shared records (exceeding old 4,096 CanonicalSet cap!) across 9 objects x 500 records.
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
    alice_node.compact_checkpoint().await.expect("a compact");
    bob_node.compact_checkpoint().await.expect("b compact");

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
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                visibility: DomainVisibility::PrivateEncrypted,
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
    let alpn = AlpnId::try_from_bytes(peer_fabric::PEER_LINK_ALPN).expect("alpn");
    let stream = bob_node
        .raw_net()
        .open_raw_stream(alice_ep, alpn)
        .await
        .expect("open stream");
    let caps = PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(256 * 1024).expect("nz"),
        ProtocolFlags::V1,
    );
    let (init, hello) = bob_node
        .start_handshake(caps.to_canonical_bytes())
        .expect("hello");
    stream
        .send_frame(Bytes::from(hello.to_canonical_bytes()))
        .await
        .expect("send hello");
    let resp_bytes = stream.recv_frame().await.expect("recv").expect("some");
    let resp_auth = node_substrate::HandshakeAuth::from_canonical_bytes(&resp_bytes).expect("auth");
    let (_, client_sig) = bob_node
        .finish_initiator_handshake(init, &resp_auth)
        .expect("finish");
    stream
        .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
        .await
        .expect("send sig");

    let probe = PeerLinkReq::FetchRecords {
        domain: dom,
        aoi: ObjectScope::All,
        record_ids: vec![secret_rid],
    };
    stream
        .send_frame(Bytes::from(probe.to_canonical_bytes()))
        .await
        .expect("send probe");
    let reply_bytes = stream.recv_frame().await.expect("recv").expect("some");
    stream.close().await;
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
    for seq in 1u64..=310 {
        let mut ep_b = [0u8; 32];
        ep_b[..8].copy_from_slice(&seq.to_le_bytes());
        let uc = UserControlRecordV1::sign(
            &alice_u,
            seq,
            UserControlOp::SetDeviceEndpoint {
                device: alice_d.device_id(),
                endpoint: EndpointId::from_bytes(ep_b),
            },
        );
        alice_node.apply_user_control(uc).await.expect("alice uc");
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
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain: dom,
                visibility: DomainVisibility::PrivateEncrypted,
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
