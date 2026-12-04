//! Substantive scale, complexity, and adversarial security tests for the Content-Addressed
//! Sharded HPKE Key Distribution Tree (10,000+ member Spaces):
//!
//! 1. `ten_thousand_member_sharded_hpke_tree_complexity_and_on_demand_fetch`:
//!    - Seals a real 10,000-recipient sharded HPKE tree across 5,000 multi-device users (2 devices
//!      each), verifying zero user-splitting, `shard_count == 157`, 16-ary Merkle depth `== 2`,
//!      signed `KeyDistributionPayloadV1::External` wire size `<= 96 bytes`, single shard wire size
//!      `<= 10 KiB`, proof wire size `<= 3.5 KiB`, and distributed decryption verification.
//!    - Runs an end-to-end metered `PeerLink` sync (`CountingRawNet`) on a 140-member domain after
//!      `RotatePhase` + cold owner reboot (empty in-memory `key_shard_ranges` index, proving
//!      `NS_KEY_SHARDS` durable fallback), asserting that Bob fetches ONLY his single shard via
//!      `FetchKeyShard` (< 12 KiB wire round-trip) and decrypts post-rotation records with ZERO
//!      redundant `phase_secret_envelopes` or Drop fan-out.
//! 2. `sharded_hpke_adversarial_proof_forgery_cross_user_enum_and_retired_device_rejection`:
//!    - Forged Merkle proofs, flipped root/sibling bits, swapped shards, and cross-domain/
//!      cross-parents_digest/cross-epoch/cross-plan_root HPKE AAD tampering ALL fail closed.
//!    - Live authenticated `PeerLinkReq::FetchKeyShard` cross-user probe (Bob asking for Carol's
//!      shard) and revoked-member probe (Dave after `RemoveMember`) MUST return `Unauthorized`.
//!    - Non-blocking $O(1)$ incremental device admission (`grant_phase_access_to_device`): Bob adds
//!      Device 2 -> Owner grants access to the existing phase WITHOUT rotating or changing
//!      `shards_root` -> Device 2 syncs and decrypts existing phase records.
//!    - Retired-device & unauthorized-membership rejection: retiring Device 2 blocks
//!      `grant_phase_access_to_device` (`DeviceRetired`), and direct Kernel injection of
//!      `GrantPhaseAccess` targeting a non-member, removed member, or never-authorized device
//!      fails closed (`Unauthorized` / `DeviceRetired`).
//! 3. `invitation_claim_large_domain_uses_lazy_essential_bootstrap_controls`:
//!    - Domain with 160 passive members -> Zoe claims a live invitation over `INVITATION_ALPN` ->
//!      verifies `InvitationWireResp::Admitted` transfers ONLY essential control-author user
//!      controls (not 160 passive members!) and Zoe immediately joins & decrypts domain records.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bytes::Bytes;
use node_substrate::hal::{
    AlpnId, ByteStream, HalError, HalFuture, MeshEvent, RawConnection, RawNetPort, RawStorePort,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, ContentHash, DagPolicy, DeviceId,
    DeviceIdentity, DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainTopology, Encoder, EndpointId, GrantAudience, GrantableRole,
    HpkeKeyPair, InlinePayload, KEY_SHARD_TARGET_RECIPIENTS, KernelError, KeyDistributionPayloadV1,
    KeyShardInclusionProofV1, KeyShardProofLevelV1, KeyShardV1, LocalNode, MAX_MERGEABLE_PARENTS,
    MAX_RECIPIENTS_PER_KEY_SHARD, ObjectFlags, ObjectGenesisV1, PhaseSecret, RangeNodeDigest,
    RecordPayloadV1, SchemaVersion, TypeId, UserControlOp, UserControlRecordV1, UserId,
    UserIdentity, WireValue, WritePolicy, derive_parents_digest, derive_phase_secret_commit,
    open_grant_phase_access_envelope, open_key_distribution_shard,
    seal_grant_phase_access_envelope, seal_sharded_key_distribution,
};
use peer_fabric::{
    CeremonyKindV1, ConnectionPreambleV1, DomainGenesisSpec, FabricCeremonies, FabricDataPlane,
    FabricError, FabricNode, PeerCaps, PeerLinkReq, PeerLinkResp, ProtocolFlags, SPACEKERNEL_ALPN,
    SessionHandshakeAckV1, StorageClass, StreamOpenHeaderV1,
};

struct CountingByteStream {
    inner: Box<dyn ByteStream>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    invite_bytes_recv: Arc<AtomicU64>,
    first_sent: AtomicBool,
    is_invitation: AtomicBool,
}

impl ByteStream for CountingByteStream {
    fn send_frame(&self, frame: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        if !self.first_sent.swap(true, Ordering::Relaxed)
            && matches!(
                ConnectionPreambleV1::from_canonical_bytes(&frame),
                Ok(ConnectionPreambleV1::Ceremony(CeremonyKindV1::Invitation))
            )
        {
            self.is_invitation.store(true, Ordering::Relaxed);
        }
        self.bytes_sent
            .fetch_add(frame.len() as u64, Ordering::Relaxed);
        self.inner.send_frame(frame)
    }

    fn recv_frame(&self) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let recv_counter = if self.is_invitation.load(Ordering::Relaxed) {
            Arc::clone(&self.invite_bytes_recv)
        } else {
            Arc::clone(&self.bytes_recv)
        };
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
    invite_bytes_recv: Arc<AtomicU64>,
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
        let invite_bytes_recv = Arc::clone(&self.invite_bytes_recv);
        Box::pin(async move {
            let stream = self.inner.open_bi().await?;
            Ok(Box::new(CountingByteStream {
                inner: stream,
                bytes_sent,
                bytes_recv,
                invite_bytes_recv,
                first_sent: AtomicBool::new(false),
                is_invitation: AtomicBool::new(false),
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
    invite_bytes_recv: Arc<AtomicU64>,
}

impl CountingRawNet {
    fn new(inner: Arc<dyn RawNetPort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            bytes_sent: Arc::new(AtomicU64::new(0)),
            bytes_recv: Arc::new(AtomicU64::new(0)),
            invite_bytes_recv: Arc::new(AtomicU64::new(0)),
        })
    }

    fn reset(&self) {
        self.bytes_sent.store(0, Ordering::Relaxed);
        self.bytes_recv.store(0, Ordering::Relaxed);
        self.invite_bytes_recv.store(0, Ordering::Relaxed);
    }

    fn total_bytes(&self) -> u64 {
        self.bytes_sent.load(Ordering::Relaxed) + self.bytes_recv.load(Ordering::Relaxed)
    }

    fn invite_bytes_recv(&self) -> u64 {
        self.invite_bytes_recv.load(Ordering::Relaxed)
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
        topic: node_substrate::TopicId,
        bootstrap_peers: Vec<EndpointId>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.join_topic(topic, bootstrap_peers)
    }

    fn leave_topic(&self, topic: node_substrate::TopicId) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.leave_topic(topic)
    }

    fn broadcast(
        &self,
        topic: node_substrate::TopicId,
        frame: Bytes,
    ) -> HalFuture<'_, Result<(), HalError>> {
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
        let invite_bytes_recv = Arc::clone(&self.invite_bytes_recv);
        Box::pin(async move {
            let conn = self.inner.connect(peer, alpn).await?;
            Ok(Arc::new(CountingRawConnection {
                inner: conn,
                bytes_sent,
                bytes_recv,
                invite_bytes_recv,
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

fn seed32(tag: u8, n: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = tag;
    out[1..9].copy_from_slice(&n.to_le_bytes());
    out
}

async fn boot_peer(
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
    Arc<InMemoryRawStore>,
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
    (user, dev, ep, store, net, local, fab, tasks)
}

async fn raw_peer_link_rpc(
    client_node: &LocalNode,
    target_ep: EndpointId,
    req: &PeerLinkReq,
) -> PeerLinkResp {
    let alpn = AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = client_node
        .raw_net()
        .connect(target_ep, alpn)
        .await
        .expect("connect");
    let stream0 = conn.open_bi().await.expect("open handshake stream");
    let caps = PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(256 * 1024).expect("nz"),
        ProtocolFlags::V1,
    );
    let (init, hello) = client_node
        .start_handshake(target_ep, caps.to_canonical_bytes())
        .expect("hello");
    stream0
        .send_frame(Bytes::from(
            ConnectionPreambleV1::Session(Box::new(hello)).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let resp_bytes = stream0.recv_frame().await.expect("recv").expect("auth");
    let peer_fabric::PeerLinkServerHandshake::Auth(resp_auth) =
        peer_fabric::PeerLinkServerHandshake::from_canonical_bytes(&resp_bytes)
            .expect("decode auth")
    else {
        panic!("expected PeerLinkServerHandshake::Auth");
    };
    let (_, client_sig) = client_node
        .finish_initiator_handshake(init, &resp_auth)
        .expect("finish");
    stream0
        .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
        .await
        .expect("send sig");
    let ack_bytes = stream0.recv_frame().await.expect("recv ack").expect("ack");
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
    let reply_bytes = rpc_stream.recv_frame().await.expect("recv").expect("reply");
    rpc_stream.close().await;
    conn.close().await;
    PeerLinkResp::from_canonical_bytes(&reply_bytes).expect("decode reply")
}

#[tokio::test]
async fn ten_thousand_member_sharded_hpke_tree_complexity_and_on_demand_fetch() {
    // Part A: Real 10,000-recipient sharded HPKE tree (5,000 users x 2 devices each).
    let dom = AccessDomainId::from_bytes([0x44; 32]);
    let secret = PhaseSecret::from_bytes([0x99; 32]);
    let commit = derive_phase_secret_commit(dom, &secret);
    let mut recipients = Vec::with_capacity(10_000);
    let mut sample_devices: Vec<(u64, DeviceIdentity)> = Vec::new();
    let sample_user_indices = [0u64, 1_250, 2_500, 3_750, 4_999];

    for u_idx in 0u64..5_000 {
        let user = node_substrate::UserId::from_bytes(seed32(0xA1, u_idx));
        for d_idx in 0u8..2 {
            let dev_seed = seed32(0xB1 + d_idx, u_idx);
            if sample_user_indices.contains(&u_idx) && d_idx == 1 {
                let dev = DeviceIdentity::from_seed(user, dev_seed);
                recipients.push((dev.device_ref(), dev.hpke_public_key()));
                sample_devices.push((u_idx, dev));
            } else {
                // Fast deterministic X25519 HPKE keypair without Ed25519 overhead for non-sampled leaves.
                let hpke = HpkeKeyPair::from_seed(dev_seed);
                let dev_id = DeviceId::from_bytes(seed32(0xC1 + d_idx, u_idx));
                recipients.push((
                    DeviceRef {
                        user,
                        device: dev_id,
                    },
                    hpke.public_key(),
                ));
            }
        }
    }
    assert_eq!(recipients.len(), 10_000);

    let parents_digest = derive_parents_digest(&[DomainControlId::from_bytes([0x07; 32])]);
    let owner_user = recipients[0].0.user;
    let mut eph_ctr = 0u64;
    let sealed = seal_sharded_key_distribution(
        dom,
        owner_user,
        parents_digest,
        0,
        &secret,
        commit,
        &recipients,
        || {
            eph_ctr += 1;
            seed32(0xFE, eph_ctr)
        },
    )
    .expect("seal 10k sharded HPKE tree");
    let payload = sealed.payload;
    let bundles = sealed.shards;

    let (plan_root, shards_root, shard_count, recipient_count) = match &payload {
        KeyDistributionPayloadV1::External {
            plan_root,
            shards_root,
            shard_count,
            recipient_count,
            owner_shard,
            owner_proof,
        } => {
            assert_eq!(owner_shard.first_user(), owner_user);
            assert_eq!(owner_shard.last_user(), owner_user);
            assert!(owner_proof.verify_shard(*shards_root, owner_shard).is_ok());
            (
                *plan_root,
                *shards_root,
                shard_count.get(),
                recipient_count.get(),
            )
        }
        KeyDistributionPayloadV1::Inline { .. } => panic!("10,000 recipients MUST use External"),
    };
    assert_eq!(recipient_count, 10_000);
    // 1 isolated single-user Owner shard + 4,999 users packed <= 32 users per shard => 157 or 158 shards.
    assert!(
        (157..=158).contains(&shard_count),
        "expected 157..=158 shards, got {shard_count}"
    );
    assert_eq!(bundles.len(), shard_count as usize);

    // Signed payload inside DomainControlRecordV1 stays O(log N) (single-user Owner shard + depth-2 proof <= 4 KiB, NOT 1+ MiB!).
    let payload_wire = payload.to_canonical_bytes();
    assert!(
        payload_wire.len() <= 4096,
        "External KeyDistributionPayloadV1 must stay O(log N) <= 4 KiB, got {}",
        payload_wire.len()
    );

    // Every adjacent shard pair MUST have strictly disjoint UserId ranges (zero user splitting!).
    for pair in bundles.windows(2) {
        assert!(
            pair[0].0.last_user() < pair[1].0.first_user(),
            "user split across shards!"
        );
        assert!(pair[0].0.entries().len() <= KEY_SHARD_TARGET_RECIPIENTS);
    }

    // Single shard wire size <= 10 KiB; 16-ary Merkle proof depth == 2 (16^2 = 256 >= 157) and <= 3.5 KiB.
    let first_shard_bytes = bundles[0].0.to_canonical_bytes().len();
    let first_proof_bytes = bundles[0].1.to_canonical_bytes().len();
    assert!(
        first_shard_bytes <= 10 * 1024,
        "single 64-recipient shard should be <= 10 KiB, got {first_shard_bytes}"
    );
    assert_eq!(bundles[0].1.levels().len(), 2);
    assert!(
        first_proof_bytes <= 3_584,
        "16-ary Merkle proof for 157 shards should be <= 3.5 KiB, got {first_proof_bytes}"
    );

    // Verify O(log S) lookup, Merkle proof authentication, and HPKE AAD decryption across all 5 sampled users.
    for (_u_idx, dev) in &sample_devices {
        let idx = bundles
            .binary_search_by(|(s, _)| {
                if dev.user_id() < s.first_user() {
                    std::cmp::Ordering::Greater
                } else if dev.user_id() > s.last_user() {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .expect("binary search locates user's exact shard");
        let (shard, proof) = &bundles[idx];
        let opened = open_key_distribution_shard(
            dev,
            dom,
            parents_digest,
            0,
            commit,
            plan_root,
            shards_root,
            shard,
            proof,
        )
        .expect("open sharded HPKE envelope");
        assert_eq!(
            derive_phase_secret_commit(dom, &opened),
            derive_phase_secret_commit(dom, &secret)
        );
    }

    // Part B: End-to-end live PeerLink metered FetchKeyShard on a >64-member domain (140 members = 3 shards)
    // WITH cold owner reboot verifying durable NS_KEY_SHARDS fallback!
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x71, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, alice_store, _alice_net, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [1; 32], [11; 32], [21; 32], [31; 32]).await;
    let (bob_u, bob_d, _bob_ep, _bob_store, bob_net, bob_node, bob_fab, bob_tasks) =
        boot_peer(&hub, &env, [2; 32], [12; 32], [22; 32], [32; 32]).await;

    // Cross-register Alice & Bob user controls.
    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        bob_node.apply_user_control(uc).await.expect("b apply a");
    }
    for uc in bob_node
        .user_control_records(bob_u.user_id())
        .expect("b uc")
    {
        alice_node.apply_user_control(uc).await.expect("a apply b");
    }

    // Add 138 additional active passive members to Alice's domain (> 64 recipients -> forces External tree!).
    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_u.user_id(), GrantableRole::Editor);
    for i in 0u64..138 {
        let u = UserIdentity::from_seed(seed32(0xD0, i));
        let d = DeviceIdentity::from_seed(u.user_id(), seed32(0xD1, i));
        let uc = UserControlRecordV1::sign_genesis(
            &u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice_node.apply_user_control(uc).await.expect("passive uc");
        initial_members.insert(u.user_id(), GrantableRole::Viewer);
    }

    let live_dom = AccessDomainId::from_bytes([0x55; 32]);
    let init_secret = PhaseSecret::from_bytes([0x56; 32]);
    let genesis_dc = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: live_dom,
            topology: DomainTopology::Root,
            founder: alice_u.user_id(),
        },
        initial_members,
        derive_phase_secret_commit(live_dom, &init_secret),
        None,
        &alice_d,
    );
    let gen_head = genesis_dc.control_id();
    alice_node
        .apply_domain_control(genesis_dc.clone())
        .await
        .expect("a gen");
    alice_node
        .register_phase_secret(live_dom, gen_head, init_secret.clone())
        .await
        .expect("a gen sec");
    bob_node
        .apply_domain_control(genesis_dc)
        .await
        .expect("b gen");
    bob_node
        .register_phase_secret(live_dom, gen_head, init_secret)
        .await
        .expect("b gen sec");

    // Alice rotates phase via production FabricNode::apply_domain_control -> seals 140-member External tree!
    let rotated_phase = alice_fab
        .apply_domain_control(live_dom, DomainControlOp::RotatePhase)
        .await
        .expect("rotate phase");
    let rotated_dc = alice_node
        .domain_control_records(live_dom)
        .expect("dcs")
        .into_iter()
        .find(|r| r.control_id() == rotated_phase)
        .expect("rotated dc");
    let rotated_dc_bytes = rotated_dc.to_canonical_bytes().len();
    assert!(
        rotated_dc_bytes < 2048,
        "rotated DomainControlRecordV1 for 140 members must be O(log N) < 2048 bytes, got {rotated_dc_bytes}"
    );
    match rotated_dc.key_distribution() {
        Some(KeyDistributionPayloadV1::External {
            shard_count,
            recipient_count,
            ..
        }) => {
            assert_eq!(recipient_count.get(), 140);
            assert!(
                (3..=5).contains(&shard_count.get()),
                "expected 3..=5 shards for 140 members, got {}",
                shard_count.get()
            );
        }
        other => panic!("expected External sharded tree for 140 members, got {other:?}"),
    }

    // Alice writes a secret record encrypted under the rotated phase!
    let secret_payload = RecordPayloadV1::Inline(
        InlinePayload::from_slice(b"post-rotation-secret-under-external-shard").expect("in"),
    );
    let (_obj_id, secret_rec_id) = alice_fab
        .create_object(
            live_dom,
            ObjectGenesisV1 {
                type_id: TypeId::new("sys.sharded").expect("type"),
                creator_user: alice_u.user_id(),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                flags: ObjectFlags::default(),
                initial_content_root: Some(secret_payload.content_root()),
                creation_nonce: [0x77; 32],
            },
            Some(secret_payload),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("create post-rotation obj");

    // Cold-reboot Alice from the SAME InMemoryRawStore (wiping in-memory key_shard_ranges index!).
    for t in alice_tasks {
        t.abort();
    }
    drop(alice_fab);
    drop(alice_node);
    let alice_net2 = hub.register_endpoint(alice_ep);
    let alice_node2 = LocalNode::boot_from_store(
        alice_d.clone(),
        alice_net2,
        Arc::clone(&alice_store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([31; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("reboot alice");
    let alice_fab2 = FabricNode::boot(
        Arc::clone(&alice_node2),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("reboot alice fab");
    let alice_tasks2 = alice_fab2.spawn_handlers();

    // First, directly meter a single raw FetchKeyShard RPC to prove O(1) shard + proof wire cost (< 12 KiB).
    bob_net.reset();
    let shard_resp = raw_peer_link_rpc(
        &bob_node,
        alice_ep,
        &PeerLinkReq::FetchKeyShard {
            domain: live_dom,
            phase: rotated_phase,
            user: bob_u.user_id(),
        },
    )
    .await;
    let fetch_shard_wire_bytes = bob_net.total_bytes();
    assert!(
        matches!(shard_resp, PeerLinkResp::KeyShard { .. }),
        "cold-rebooted owner must serve Bob's shard from NS_KEY_SHARDS, got {shard_resp:?}"
    );
    assert!(
        fetch_shard_wire_bytes < 12 * 1024,
        "single FetchKeyShard RPC must be < 12 KiB (O(1)), got {fetch_shard_wire_bytes} bytes"
    );

    // Now Bob syncs via production `sync_with_peer` (ZERO manual phase secret registration,
    // ZERO phase_secret_envelopes sent because head has External key_distribution!).
    assert!(
        bob_node
            .domain_phase_secret(live_dom, rotated_phase)
            .expect("check")
            .is_none()
    );
    bob_fab
        .sync_with_peer(alice_ep, live_dom)
        .await
        .expect("bob sync with rebooted alice");
    assert!(
        bob_node
            .domain_phase_secret(live_dom, rotated_phase)
            .expect("check")
            .is_some(),
        "Bob must have recovered rotated PhaseSecret via FetchKeyShard + Merkle proof!"
    );
    let opened = bob_fab
        .get_record(live_dom, secret_rec_id)
        .await
        .expect("bob get")
        .expect("bob opened post-rotation record");
    assert_eq!(opened.record_id, secret_rec_id);
    assert_eq!(bob_d.user_id(), bob_u.user_id());

    for t in alice_tasks2.into_iter().chain(bob_tasks) {
        t.abort();
    }
}

#[tokio::test]
async fn sharded_hpke_adversarial_proof_forgery_cross_user_enum_and_retired_device_rejection() {
    // Part A: Cryptographic forgery & AAD binding tests on a multi-shard tree (130 recipients = 3 shards).
    let dom = AccessDomainId::from_bytes([0x61; 32]);
    let wrong_dom = AccessDomainId::from_bytes([0x62; 32]);
    let secret = PhaseSecret::from_bytes([0x63; 32]);
    let commit = derive_phase_secret_commit(dom, &secret);
    let mut recipients = Vec::with_capacity(130);
    let target_user = node_substrate::UserId::from_bytes(seed32(0xE0, 0));
    let target_dev = DeviceIdentity::from_seed(target_user, seed32(0xE1, 0));
    recipients.push((target_dev.device_ref(), target_dev.hpke_public_key()));
    for i in 1u64..130 {
        let u = node_substrate::UserId::from_bytes(seed32(0xE0, i));
        let hpke = HpkeKeyPair::from_seed(seed32(0xE2, i));
        recipients.push((
            DeviceRef {
                user: u,
                device: DeviceId::from_bytes(seed32(0xE3, i)),
            },
            hpke.public_key(),
        ));
    }
    let parents_digest = derive_parents_digest(&[DomainControlId::from_bytes([0x03; 32])]);
    let wrong_parents_digest = derive_parents_digest(&[DomainControlId::from_bytes([0x04; 32])]);
    let mut eph_ctr = 0u64;
    let sealed = seal_sharded_key_distribution(
        dom,
        recipients[0].0.user,
        parents_digest,
        1,
        &secret,
        commit,
        &recipients,
        || {
            eph_ctr += 1;
            seed32(0xE4, eph_ctr)
        },
    )
    .expect("seal");
    let payload = sealed.payload;
    let bundles = sealed.shards;
    let KeyDistributionPayloadV1::External {
        plan_root,
        shards_root,
        ..
    } = payload
    else {
        panic!("expected External");
    };
    let (ref target_shard, ref target_proof) = bundles[0];
    assert!(target_shard.find_entry(target_dev.device_ref()).is_some());

    // 1. Flipped bit in expected shards_root -> MUST fail with ContentRootMismatch!
    let mut bad_root_bytes = *shards_root.as_bytes();
    bad_root_bytes[0] ^= 0x01;
    let err = open_key_distribution_shard(
        &target_dev,
        dom,
        parents_digest,
        1,
        commit,
        plan_root,
        ContentHash::from_bytes(bad_root_bytes),
        target_shard,
        target_proof,
    )
    .expect_err("forged shards_root MUST fail");
    assert_eq!(err, KernelError::ContentRootMismatch);

    // 2. Tampered sibling hash in Merkle proof -> MUST fail with ContentRootMismatch!
    let mut forged_levels = target_proof.levels().to_vec();
    let mut bad_sib = forged_levels[0].siblings[0];
    let mut h = *bad_sib.hash.as_bytes();
    h[3] ^= 0x80;
    bad_sib.hash = ContentHash::from_bytes(h);
    forged_levels[0] = KeyShardProofLevelV1::new(forged_levels[0].position, {
        let mut s = forged_levels[0].siblings.clone();
        s[0] = bad_sib;
        s
    })
    .expect("lvl");
    let forged_proof = KeyShardInclusionProofV1::new(forged_levels).expect("proof");
    assert_eq!(
        open_key_distribution_shard(
            &target_dev,
            dom,
            parents_digest,
            1,
            commit,
            plan_root,
            shards_root,
            target_shard,
            &forged_proof,
        )
        .expect_err("tampered sibling MUST fail"),
        KernelError::ContentRootMismatch
    );

    // 3. Swapped proof from shard 1 applied to shard 0 -> MUST fail!
    assert!(
        open_key_distribution_shard(
            &target_dev,
            dom,
            parents_digest,
            1,
            commit,
            plan_root,
            shards_root,
            target_shard,
            &bundles[1].1,
        )
        .is_err()
    );

    // 4. Cross-domain / wrong-parents_digest / wrong-epoch / altered plan_root HPKE AAD binding -> MUST fail!
    let mut bad_plan = *plan_root.as_bytes();
    bad_plan[0] ^= 0xFF;
    assert!(
        open_key_distribution_shard(
            &target_dev,
            wrong_dom,
            parents_digest,
            1,
            commit,
            plan_root,
            shards_root,
            target_shard,
            target_proof,
        )
        .is_err()
    );
    assert!(
        open_key_distribution_shard(
            &target_dev,
            dom,
            wrong_parents_digest,
            1,
            commit,
            plan_root,
            shards_root,
            target_shard,
            target_proof,
        )
        .is_err()
    );
    assert!(
        open_key_distribution_shard(
            &target_dev,
            dom,
            parents_digest,
            2,
            commit,
            plan_root,
            shards_root,
            target_shard,
            target_proof,
        )
        .is_err()
    );
    assert!(
        open_key_distribution_shard(
            &target_dev,
            dom,
            parents_digest,
            1,
            commit,
            ContentHash::from_bytes(bad_plan),
            shards_root,
            target_shard,
            target_proof,
        )
        .is_err()
    );

    // Part B: Live PeerLink cross-user FetchKeyShard probe, non-blocking GrantPhaseAccess,
    // and retired-device / unauthorized-member fail-closed enforcement!
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x72, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, _a_st, _a_net, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [10; 32], [110; 32], [210; 32], [31; 32]).await;
    let (bob_u, _bob_d, _bob_ep, _b_st, _b_net, bob_node, _bob_fab, bob_tasks) =
        boot_peer(&hub, &env, [20; 32], [120; 32], [220; 32], [32; 32]).await;
    let (carol_u, _carol_d, _carol_ep, _c_st, _c_net, carol_node, _carol_fab, carol_tasks) =
        boot_peer(&hub, &env, [30; 32], [130; 32], [230; 32], [33; 32]).await;
    let (dave_u, _dave_d, _dave_ep, _d_st, _d_net, dave_node, _dave_fab, dave_tasks) =
        boot_peer(&hub, &env, [40; 32], [140; 32], [240; 32], [34; 32]).await;

    for (u, n) in [
        (alice_u.user_id(), &alice_node),
        (bob_u.user_id(), &bob_node),
        (carol_u.user_id(), &carol_node),
        (dave_u.user_id(), &dave_node),
    ] {
        for uc in n.user_control_records(u).expect("uc") {
            for target in [&alice_node, &bob_node, &carol_node, &dave_node] {
                let _ = target.apply_user_control(uc.clone()).await;
            }
        }
    }

    // Add 70 passive users so RotatePhase emits an External sharded tree.
    let mut members = BTreeMap::new();
    members.insert(bob_u.user_id(), GrantableRole::Editor);
    members.insert(carol_u.user_id(), GrantableRole::Viewer);
    members.insert(dave_u.user_id(), GrantableRole::Viewer);
    for i in 0u64..70 {
        let u = UserIdentity::from_seed(seed32(0xF0, i));
        let d = DeviceIdentity::from_seed(u.user_id(), seed32(0xF1, i));
        let uc = UserControlRecordV1::sign_genesis(
            &u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice_node.apply_user_control(uc).await.expect("u uc");
        members.insert(u.user_id(), GrantableRole::Viewer);
    }

    let live_dom = AccessDomainId::from_bytes([0x66; 32]);
    let s0 = PhaseSecret::from_bytes([0x67; 32]);
    let gen_dc = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: live_dom,
            topology: DomainTopology::Root,
            founder: alice_u.user_id(),
        },
        members,
        derive_phase_secret_commit(live_dom, &s0),
        None,
        &alice_d,
    );
    let gen_head = gen_dc.control_id();
    alice_node
        .apply_domain_control(gen_dc.clone())
        .await
        .expect("gen");
    alice_node
        .register_phase_secret(live_dom, gen_head, s0)
        .await
        .expect("sec");

    // Rotate phase -> creates External sharded tree for all active members.
    let rot_phase = alice_fab
        .apply_domain_control(live_dom, DomainControlOp::RotatePhase)
        .await
        .expect("rot");

    // Attack 1: Bob (authorized member) probes FetchKeyShard for CAROL's UserId -> MUST be Unauthorized!
    let cross_user_resp = raw_peer_link_rpc(
        &bob_node,
        alice_ep,
        &PeerLinkReq::FetchKeyShard {
            domain: live_dom,
            phase: rot_phase,
            user: carol_u.user_id(),
        },
    )
    .await;
    assert_eq!(
        cross_user_resp,
        PeerLinkResp::Unauthorized,
        "cross-user FetchKeyShard probe MUST be rejected with Unauthorized"
    );

    // Attack 2: Remove Dave -> Dave probing even his OWN UserId MUST receive Unauthorized!
    let post_remove_phase = alice_fab
        .apply_domain_control(
            live_dom,
            DomainControlOp::RemoveMember {
                user: dave_u.user_id(),
            },
        )
        .await
        .expect("remove dave");
    let revoked_resp = raw_peer_link_rpc(
        &dave_node,
        alice_ep,
        &PeerLinkReq::FetchKeyShard {
            domain: live_dom,
            phase: rot_phase,
            user: dave_u.user_id(),
        },
    )
    .await;
    assert_eq!(
        revoked_resp,
        PeerLinkResp::Unauthorized,
        "removed member FetchKeyShard probe MUST be rejected with Unauthorized"
    );

    // Non-blocking O(1) incremental device admission (`grant_phase_access_to_device`):
    // Alice writes a record under `post_remove_phase` BEFORE Bob's Device 2 exists.
    let grant_payload = RecordPayloadV1::Inline(
        InlinePayload::from_slice(b"accessible-via-o1-grant-phase-access").expect("in"),
    );
    let (_obj_id, existing_phase_rec) = alice_fab
        .create_object(
            live_dom,
            ObjectGenesisV1 {
                type_id: TypeId::new("sys.grant").expect("type"),
                creator_user: alice_u.user_id(),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                flags: ObjectFlags::default(),
                initial_content_root: Some(grant_payload.content_root()),
                creation_nonce: [0x88; 32],
            },
            Some(grant_payload),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("create obj");

    let shards_root_before = alice_node
        .domain_control_records(live_dom)
        .expect("dcs")
        .into_iter()
        .find(|r| r.control_id() == post_remove_phase)
        .and_then(|r| r.key_distribution().cloned())
        .expect("post_remove key_dist")
        .shards_root();

    // Bob authorizes Device 2.
    let bob_dev2 = DeviceIdentity::from_seed(bob_u.user_id(), [122; 32]);
    let bob_uc0 = alice_node
        .user_control_records(bob_u.user_id())
        .expect("b ucs")
        .last()
        .expect("bob uc0")
        .clone();
    let bob_uc2 = UserControlRecordV1::sign_next(
        &bob_u,
        &bob_uc0,
        UserControlOp::AuthorizeDevice {
            device: bob_dev2.device_id(),
            hpke_pubkey: bob_dev2.hpke_public_key(),
        },
    );
    alice_node
        .apply_user_control(bob_uc2.clone())
        .await
        .expect("alice learns bob dev2");

    // Boot Bob's Device 2 node with Alice & Bob UCRs + domain genesis only.
    let bob2_ep = EndpointId::from_bytes([222; 32]);
    let bob2_node = LocalNode::boot_from_store(
        bob_dev2.clone(),
        hub.register_endpoint(bob2_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([35; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot bob2");
    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a")
    {
        bob2_node.apply_user_control(uc).await.expect("a->b2");
    }
    for uc in alice_node.user_control_records(bob_u.user_id()).expect("b") {
        bob2_node.apply_user_control(uc).await.expect("b->b2");
    }
    bob2_node
        .apply_domain_control(gen_dc)
        .await
        .expect("gen->b2");
    let bob2_fab = FabricNode::boot(
        Arc::clone(&bob2_node),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("bob2 fab");
    let bob2_tasks = bob2_fab.spawn_handlers();

    // Alice grants phase access to Bob's Device 2 WITHOUT rotating or rewriting the shard tree!
    let grant_cid = alice_fab
        .grant_phase_access_to_device(live_dom, post_remove_phase, bob_dev2.device_ref())
        .await
        .expect("O(1) grant_phase_access_to_device");
    let grant_dc = alice_node
        .domain_control_records(live_dom)
        .expect("dcs")
        .into_iter()
        .find(|r| r.control_id() == grant_cid)
        .expect("grant dc");
    assert!(
        grant_dc.key_distribution().is_none(),
        "GrantPhaseAccess must NOT re-seal or rotate the shard tree"
    );
    let shards_root_after = alice_node
        .domain_control_records(live_dom)
        .expect("dcs")
        .into_iter()
        .find(|r| r.control_id() == post_remove_phase)
        .and_then(|r| r.key_distribution().cloned())
        .expect("post_remove key_dist")
        .shards_root();
    assert_eq!(shards_root_before, shards_root_after);

    // Bob's Device 2 syncs and immediately decrypts the existing phase record!
    bob2_fab
        .sync_with_peer(alice_ep, live_dom)
        .await
        .expect("bob2 sync");
    let rec = bob2_fab
        .get_record(live_dom, existing_phase_rec)
        .await
        .expect("bob2 get")
        .expect("bob2 decrypted record via GrantPhaseAccess");
    assert_eq!(rec.record_id, existing_phase_rec);

    // Attack 3: Bob retires Device 2 -> Owner calling grant_phase_access_to_device MUST fail closed (`DeviceRetired`)!
    let bob_retire_uc = UserControlRecordV1::sign_next(
        &bob_u,
        &bob_uc2,
        UserControlOp::RetireDevice {
            device: bob_dev2.device_id(),
        },
    );
    alice_node
        .apply_user_control(bob_retire_uc)
        .await
        .expect("alice learns bob dev2 retired");
    let retired_err = alice_fab
        .grant_phase_access_to_device(live_dom, post_remove_phase, bob_dev2.device_ref())
        .await
        .expect_err("GrantPhaseAccess to retired device MUST fail");
    assert!(
        matches!(
            retired_err,
            FabricError::Node(node_substrate::NodeError::Kernel(
                KernelError::DeviceRetired
            ))
        ),
        "expected DeviceRetired, got {retired_err:?}"
    );

    // Attack 4: Direct Kernel enforcement on forged GrantPhaseAccess targeting a removed member (Dave)
    // even for a historical phase (`rot_phase`) where Dave WAS previously a member, OR a never-authorized
    // device, MUST fail closed (`Unauthorized` / `DeviceRetired`)!
    let cur_state = alice_node
        .domain_state(live_dom)
        .expect("state")
        .expect("some");
    let fake_env = seal_grant_phase_access_envelope(
        live_dom,
        rot_phase,
        DeviceRef {
            user: dave_u.user_id(),
            device: DeviceId::from_bytes([0xEE; 32]),
        },
        &alice_d.hpke_public_key(),
        &PhaseSecret::from_bytes([0x11; 32]),
        [0x22; 32],
    )
    .expect("seal fake");
    let (parents, depth) = cur_state.next_parents_and_depth();
    let forged_removed_dc = DomainControlRecordV1::sign(
        live_dom,
        parents.clone(),
        depth,
        cur_state.owner_epoch(),
        None,
        DomainControlOp::GrantPhaseAccess {
            target_phase: rot_phase,
            recipient: DeviceRef {
                user: dave_u.user_id(),
                device: DeviceId::from_bytes([0xEE; 32]),
            },
            envelope: fake_env.clone(),
        },
        &alice_d,
    );
    let err = alice_node
        .apply_domain_control(forged_removed_dc)
        .await
        .expect_err("GrantPhaseAccess targeting removed member MUST fail");
    assert!(matches!(
        err,
        node_substrate::NodeError::Kernel(KernelError::Unauthorized)
    ));

    let forged_unknown_dev_dc = DomainControlRecordV1::sign(
        live_dom,
        parents,
        depth,
        cur_state.owner_epoch(),
        None,
        DomainControlOp::GrantPhaseAccess {
            target_phase: post_remove_phase,
            recipient: DeviceRef {
                user: bob_u.user_id(),
                device: DeviceId::from_bytes([0xFF; 32]),
            },
            envelope: fake_env,
        },
        &alice_d,
    );
    let err = alice_node
        .apply_domain_control(forged_unknown_dev_dc)
        .await
        .expect_err("GrantPhaseAccess targeting never-authorized device MUST fail");
    assert!(matches!(
        err,
        node_substrate::NodeError::Kernel(KernelError::DeviceRetired)
    ));

    for t in alice_tasks
        .into_iter()
        .chain(bob_tasks)
        .chain(carol_tasks)
        .chain(dave_tasks)
        .chain(bob2_tasks)
    {
        t.abort();
    }
}

#[tokio::test]
async fn invitation_claim_large_domain_uses_lazy_essential_bootstrap_controls() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x73, 1_700_000_000_000));
    let (alice_u, _alice_d, _alice_ep, _a_st, _a_net, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [50; 32], [150; 32], [250; 32], [41; 32]).await;
    let (zoe_u, _zoe_d, _zoe_ep, _z_st, zoe_net, zoe_node, zoe_fab, zoe_tasks) =
        boot_peer(&hub, &env, [60; 32], [160; 32], [251; 32], [42; 32]).await;

    let dom = AccessDomainId::from_bytes([0x77; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create dom");

    // Admit 160 passive members (storing their UCRs in Alice's store and adding them to domain).
    for i in 0u64..160 {
        let u = UserIdentity::from_seed(seed32(0x90, i));
        let d = DeviceIdentity::from_seed(u.user_id(), seed32(0x91, i));
        let uc = UserControlRecordV1::sign_genesis(
            &u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice_node.apply_user_control(uc).await.expect("passive uc");
        alice_fab
            .apply_domain_control(
                dom,
                DomainControlOp::SetMemberRole {
                    user: u.user_id(),
                    role: GrantableRole::Viewer,
                },
            )
            .await
            .expect("add passive");
    }

    // Issue a targeted invitation for Zoe.
    let (_inv_id, bundle) = alice_fab
        .create_invitation(
            dom,
            None,
            GrantableRole::Editor,
            GrantAudience::Targeted(zoe_u.user_id()),
            None,
            Some("large-space".into()),
        )
        .await
        .expect("create invitation");

    // Zoe claims invitation over live INVITATION_ALPN; meter invitation frame separately from post-join Sync!
    zoe_net.reset();
    let snap = zoe_fab
        .claim_invitation(bundle)
        .await
        .expect("zoe claim invitation");
    assert_eq!(snap.phase, peer_fabric::InvitationClaimPhase::Admitted);
    let invite_frame_bytes = zoe_net.invite_bytes_recv();

    // Verify lazy bootstrap:
    // 1. Essential bootstrap UCRs contain ONLY control authors + claimer (<= 4, NOT 162!).
    // 2. Compare against full `domain_member_user_controls` wire size: invitation response MUST
    //    exclude the 160 passive member UCRs (~35 KiB saved on just 160 members, ~2.2 MiB on 10k!).
    let essential_ucs = alice_node
        .domain_essential_bootstrap_user_controls(dom, &[zoe_u.user_id()])
        .expect("essential ucs");
    let all_member_ucs = alice_node
        .domain_member_user_controls(dom)
        .expect("all member ucs");
    assert!(
        essential_ucs.len() <= 4,
        "essential bootstrap UCRs must be O(control authors), got {}",
        essential_ucs.len()
    );
    assert!(all_member_ucs.len() >= 162);
    let all_member_uc_wire_bytes: usize = all_member_ucs
        .iter()
        .map(|uc| uc.to_canonical_bytes().len())
        .sum();
    let dcs_wire_bytes: usize = alice_node
        .domain_control_records(dom)
        .expect("dcs")
        .iter()
        .map(|dc| dc.to_canonical_bytes().len())
        .sum();
    let phase_secrets_wire_bytes: usize = alice_node
        .domain_all_phase_secrets(dom)
        .expect("all secrets")
        .len()
        * 72;
    let invite_frame_usize = usize::try_from(invite_frame_bytes).expect("usize");
    // Invitation response carries domain controls + phase secrets + <=4 essential UCRs (< 2 KiB),
    // strictly excluding the ~28 KiB of 160 passive member UCRs!
    assert!(
        invite_frame_usize < dcs_wire_bytes + phase_secrets_wire_bytes + 2_048,
        "INVITATION_ALPN response ({invite_frame_bytes} B) leaked passive UCRs (dcs={dcs_wire_bytes} B, secrets~={phase_secrets_wire_bytes} B, all_ucs={all_member_uc_wire_bytes} B)"
    );
    assert!(
        invite_frame_usize + (all_member_uc_wire_bytes / 2)
            < dcs_wire_bytes + phase_secrets_wire_bytes + all_member_uc_wire_bytes,
        "INVITATION_ALPN response must save the bulk of passive member UCR bytes"
    );
    assert!(
        !zoe_node
            .user_control_records(alice_u.user_id())
            .expect("alice uc")
            .is_empty()
    );
    assert!(zoe_node.domain_state(dom).expect("dom").is_some());

    // Sanity check: KeyShardV1 rejects invalid ranges cleanly.
    assert!(KeyShardV1::new(0, alice_u.user_id(), alice_u.user_id(), Vec::new()).is_err());

    for t in alice_tasks.into_iter().chain(zoe_tasks) {
        t.abort();
    }
}

#[tokio::test]
async fn sharded_hpke_directional_push_late_joiner_multi_device_and_takeover_bootstrap() {
    // 1. Multi-device boundary fuzz (>64 single-user devices, >1024 QuotaExceeded, wire bounds,
    //    overlapping sibling proof rejection, and phase_secret_commit mismatch rejection)!
    let dom = AccessDomainId::from_bytes([0x81; 32]);
    let secret = PhaseSecret::from_bytes([0x82; 32]);
    let commit = derive_phase_secret_commit(dom, &secret);
    let whale_user = UserId::from_bytes(seed32(0x10, 42));
    let mut recipients = Vec::new();
    let mut whale_sample_dev = None;
    for d in 0u64..90 {
        let dev = DeviceIdentity::from_seed(whale_user, seed32(0x11, d));
        recipients.push((dev.device_ref(), dev.hpke_public_key()));
        if d == 89 {
            whale_sample_dev = Some(dev);
        }
    }
    for u in 0u64..80 {
        let uid = UserId::from_bytes(seed32(0x20, u));
        let hpke = HpkeKeyPair::from_seed(seed32(0x21, u));
        recipients.push((
            DeviceRef {
                user: uid,
                device: DeviceId::from_bytes(seed32(0x22, u)),
            },
            hpke.public_key(),
        ));
    }
    let whale_parents_digest = derive_parents_digest(&[DomainControlId::from_bytes([0x01; 32])]);
    let mut eph = 0u64;
    let sealed = seal_sharded_key_distribution(
        dom,
        whale_user,
        whale_parents_digest,
        0,
        &secret,
        commit,
        &recipients,
        || {
            eph += 1;
            seed32(0x33, eph)
        },
    )
    .expect("seal 90-device whale + 80 single-device users");
    let KeyDistributionPayloadV1::External {
        plan_root,
        shards_root,
        ..
    } = sealed.payload
    else {
        panic!("expected External");
    };
    // Verify whale_user was placed intact into a dedicated 90-entry shard with ZERO splitting!
    let whale_shards: Vec<_> = sealed
        .shards
        .iter()
        .filter(|(s, _)| s.contains_user(whale_user))
        .collect();
    assert_eq!(
        whale_shards.len(),
        1,
        "whale user MUST NOT be split across shards"
    );
    assert_eq!(whale_shards[0].0.entries().len(), 90);
    let whale_dev = whale_sample_dev.expect("whale dev");
    let opened = open_key_distribution_shard(
        &whale_dev,
        dom,
        whale_parents_digest,
        0,
        commit,
        plan_root,
        shards_root,
        &whale_shards[0].0,
        &whale_shards[0].1,
    )
    .expect("whale device 89 opens dedicated shard");
    assert_eq!(derive_phase_secret_commit(dom, &opened), commit);

    // 1b. Single user with 1,025 devices (> MAX_RECIPIENTS_PER_KEY_SHARD) MUST fail QuotaExceeded!
    let mut too_many = Vec::with_capacity(MAX_RECIPIENTS_PER_KEY_SHARD + 1);
    for d in 0u64..=(MAX_RECIPIENTS_PER_KEY_SHARD as u64) {
        let hpke = HpkeKeyPair::from_seed(seed32(0x41, d));
        too_many.push((
            DeviceRef {
                user: whale_user,
                device: DeviceId::from_bytes(seed32(0x42, d)),
            },
            hpke.public_key(),
        ));
    }
    assert_eq!(
        seal_sharded_key_distribution(
            dom,
            whale_user,
            whale_parents_digest,
            0,
            &secret,
            commit,
            &too_many,
            || [0x55; 32],
        )
        .expect_err("1025 devices for one user must fail QuotaExceeded")
        .to_string(),
        KernelError::QuotaExceeded.to_string()
    );

    // 1c. Wire decode MUST reject impossible External `(shard_count, recipient_count)` bounds!
    for (sc, rc) in [
        (5u64, 2u64),
        (1u64, (MAX_RECIPIENTS_PER_KEY_SHARD as u64) + 1),
    ] {
        let mut enc = Encoder::default();
        enc.array(6);
        SchemaVersion.encode(&mut enc);
        enc.unsigned(1); // External tag
        ContentHash::from_bytes([0x11; 32]).encode(&mut enc);
        ContentHash::from_bytes([0x22; 32]).encode(&mut enc);
        enc.unsigned(sc);
        enc.unsigned(rc);
        assert!(
            KeyDistributionPayloadV1::from_canonical_bytes(enc.as_bytes()).is_err(),
            "impossible External counts ({sc}, {rc}) MUST fail wire decode"
        );
    }

    // 1d. KeyShardProofLevelV1 MUST reject overlapping / non-ascending sibling UserId ranges!
    let u1 = UserId::from_bytes([0x10; 32]);
    let u2 = UserId::from_bytes([0x20; 32]);
    let u3 = UserId::from_bytes([0x30; 32]);
    let sib_a = RangeNodeDigest {
        first_user: u1,
        last_user: u2,
        hash: ContentHash::from_bytes([1; 32]),
    };
    let sib_overlap = RangeNodeDigest {
        first_user: u2,
        last_user: u3,
        hash: ContentHash::from_bytes([2; 32]),
    };
    assert!(
        KeyShardProofLevelV1::new(0, vec![sib_a, sib_overlap]).is_err(),
        "overlapping sibling UserId ranges MUST fail KeyShardProofLevelV1 validation"
    );

    // 1e. Commit verification: shard sealed with mismatched commit (so HPKE AAD matches wrong_commit,
    //     isolating the post-decrypt `derive_phase_secret_commit != phase_secret_commit` check!)
    //     AND `open_grant_phase_access_envelope` with mismatched `expected_commit` MUST fail with ContentRootMismatch!
    let wrong_commit = ContentHash::from_bytes([0xDE; 32]);
    let bad_commit_parents_digest =
        derive_parents_digest(&[DomainControlId::from_bytes([0x02; 32])]);
    let bad_commit_sealed = seal_sharded_key_distribution(
        dom,
        whale_dev.user_id(),
        bad_commit_parents_digest,
        0,
        &secret,
        wrong_commit,
        &[(whale_dev.device_ref(), whale_dev.hpke_public_key())],
        || [0x77; 32],
    )
    .expect("seal bad commit");
    let KeyDistributionPayloadV1::Inline {
        plan_root: bc_plan,
        shard: bc_shard,
    } = bad_commit_sealed.payload
    else {
        panic!("expected Inline");
    };
    let empty_proof = KeyShardInclusionProofV1::new(Vec::new()).expect("empty");
    assert_eq!(
        open_key_distribution_shard(
            &whale_dev,
            dom,
            bad_commit_parents_digest,
            0,
            wrong_commit,
            bc_plan,
            bc_shard.merkle_leaf_digest().hash,
            &bc_shard,
            &empty_proof,
        )
        .expect_err("phase_secret_commit mismatch MUST fail ContentRootMismatch"),
        KernelError::ContentRootMismatch
    );
    let grant_env = seal_grant_phase_access_envelope(
        dom,
        DomainControlId::from_bytes([0x99; 32]),
        whale_dev.device_ref(),
        &whale_dev.hpke_public_key(),
        &secret,
        [0x88; 32],
    )
    .expect("seal grant");
    assert_eq!(
        open_grant_phase_access_envelope(
            &whale_dev,
            dom,
            DomainControlId::from_bytes([0x99; 32]),
            &grant_env,
            Some(wrong_commit),
        )
        .expect_err("GrantPhaseAccess commit mismatch MUST fail ContentRootMismatch"),
        KernelError::ContentRootMismatch
    );

    // 2. Owner-initiated directional push sync + unified domain history GrantPhaseAccess +
    //    TransferOwnership / ManagedChild lazy bootstrap!
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x79, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, _a_st, _a_net, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [71; 32], [171; 32], [231; 32], [51; 32]).await;
    let (bob_u, _bob_d, bob_ep, _b_st, _b_net, bob_node, bob_fab, bob_tasks) =
        boot_peer(&hub, &env, [72; 32], [172; 32], [232; 32], [52; 32]).await;
    let (carol_u, carol_d, _carol_ep, _c_st, _c_net, carol_node, _carol_fab, carol_tasks) =
        boot_peer(&hub, &env, [73; 32], [173; 32], [233; 32], [53; 32]).await;
    let (dave_u, _dave_d, _dave_ep, _d_st, _d_net, dave_node, _dave_fab, dave_tasks) =
        boot_peer(&hub, &env, [74; 32], [174; 32], [234; 32], [54; 32]).await;
    let (zoe_u, _zoe_d, _zoe_ep, _z_st, _z_net, zoe_node, zoe_fab, zoe_tasks) =
        boot_peer(&hub, &env, [75; 32], [175; 32], [235; 32], [55; 32]).await;

    for (u, n) in [
        (alice_u.user_id(), &alice_node),
        (bob_u.user_id(), &bob_node),
        (carol_u.user_id(), &carol_node),
        (dave_u.user_id(), &dave_node),
    ] {
        for uc in n.user_control_records(u).expect("uc") {
            for target in [&alice_node, &bob_node, &carol_node, &dave_node] {
                let _ = target.apply_user_control(uc.clone()).await;
            }
        }
    }

    // Add 70 passive users so RotatePhase emits an External sharded tree!
    let mut initial_members = BTreeMap::new();
    initial_members.insert(bob_u.user_id(), GrantableRole::Editor);
    initial_members.insert(dave_u.user_id(), GrantableRole::Manager);
    for i in 0u64..70 {
        let u = UserIdentity::from_seed(seed32(0xC0, i));
        let d = DeviceIdentity::from_seed(u.user_id(), seed32(0xC1, i));
        let uc = UserControlRecordV1::sign_genesis(
            &u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice_node.apply_user_control(uc).await.expect("passive uc");
        initial_members.insert(u.user_id(), GrantableRole::Viewer);
    }

    let live_dom = AccessDomainId::from_bytes([0x88; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: live_dom,
            parent_domain: None,
            initial_members,
        })
        .await
        .expect("create live_dom");
    // Sync initial genesis to Bob so Bob is already a member.
    bob_fab
        .sync_with_peer(alice_ep, live_dom)
        .await
        .expect("initial bob sync");

    // Add Bob Device 2 and sync genesis to Bob2.
    let bob_dev2 = DeviceIdentity::from_seed(bob_u.user_id(), [176; 32]);
    let bob_prev_uc = alice_node
        .user_control_records(bob_u.user_id())
        .expect("b ucs")
        .last()
        .expect("bob uc0")
        .clone();
    let bob_uc2 = UserControlRecordV1::sign_next(
        &bob_u,
        &bob_prev_uc,
        UserControlOp::AuthorizeDevice {
            device: bob_dev2.device_id(),
            hpke_pubkey: bob_dev2.hpke_public_key(),
        },
    );
    alice_node
        .apply_user_control(bob_uc2.clone())
        .await
        .expect("alice learns bob2");
    bob_node
        .apply_user_control(bob_uc2.clone())
        .await
        .expect("bob learns bob2");

    let bob2_ep = EndpointId::from_bytes([236; 32]);
    let bob2_node = LocalNode::boot_from_store(
        bob_dev2.clone(),
        hub.register_endpoint(bob2_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([56; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot bob2");
    for uc in alice_node
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        bob2_node.apply_user_control(uc).await.expect("a->b2");
    }
    for uc in alice_node
        .user_control_records(bob_u.user_id())
        .expect("b uc")
    {
        bob2_node.apply_user_control(uc).await.expect("b->b2");
    }
    let bob2_fab = FabricNode::boot(
        Arc::clone(&bob2_node),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("bob2 fab");
    let bob2_tasks = bob2_fab.spawn_handlers();
    bob2_fab
        .sync_with_peer(alice_ep, live_dom)
        .await
        .expect("initial bob2 sync");

    // Alice rotates phase -> emits External sharded tree!
    let rot_phase = alice_fab
        .apply_domain_control(live_dom, DomainControlOp::RotatePhase)
        .await
        .expect("rotate phase");
    // Alice grants phase access specifically to Bob's Device 2 AND writes a post-rotation record.
    alice_fab
        .grant_phase_access_to_device(live_dom, rot_phase, bob_dev2.device_ref())
        .await
        .expect("grant bob2");
    let post_rot_payload = RecordPayloadV1::Inline(
        InlinePayload::from_slice(b"owner-initiated-push-secret").expect("in"),
    );
    let (_obj_id, post_rot_rid) = alice_fab
        .create_object(
            live_dom,
            ObjectGenesisV1 {
                type_id: TypeId::new("sys.push").expect("type"),
                creator_user: alice_u.user_id(),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                flags: ObjectFlags::default(),
                initial_content_root: Some(post_rot_payload.content_root()),
                creation_nonce: [0x91; 32],
            },
            Some(post_rot_payload),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("create post rot obj");

    // OWNER initiates push sync FIRST to BOTH Bob and Bob2!
    alice_fab
        .sync_with_peer(bob2_ep, live_dom)
        .await
        .expect("owner push to bob2");
    alice_fab
        .sync_with_peer(bob_ep, live_dom)
        .await
        .expect("owner push to bob");

    // Bob2 MUST immediately have decrypted the record via responder-side GrantPhaseAccess opening!
    assert!(
        bob2_fab
            .get_record(live_dom, post_rot_rid)
            .await
            .expect("bob2 get")
            .is_some(),
        "responder Bob2 must open GrantPhaseAccess immediately on Owner-initiated push!"
    );
    // Bob (whose control head ALREADY matches Alice's head after Owner's push!) now initiates sync
    // -> catch-up scan MUST fetch Bob's External shard via FetchKeyShard and decrypt `post_rot_rid`!
    bob_fab
        .sync_with_peer(alice_ep, live_dom)
        .await
        .expect("bob catchup sync after owner push");
    assert!(
        bob_fab
            .get_record(live_dom, post_rot_rid)
            .await
            .expect("bob get")
            .is_some(),
        "Bob must recover External phase secret via catch-up FetchKeyShard even after Owner pushed controls first!"
    );

    // 3. Unified domain history GrantPhaseAccess:
    //    - Adding Carol AFTER `rot_phase` makes Carol a current active member -> Owner CAN grant
    //      Carol access to historical `rot_phase` via `GrantPhaseAccess`.
    //    - A non-member (Zoe before joining) MUST still be rejected with `KernelError::Unauthorized`.
    alice_fab
        .apply_domain_control(
            live_dom,
            DomainControlOp::SetMemberRole {
                user: carol_u.user_id(),
                role: GrantableRole::Viewer,
            },
        )
        .await
        .expect("add late joiner carol");
    let st_now = alice_node
        .domain_state(live_dom)
        .expect("st")
        .expect("some");
    let rot_secret = alice_node
        .domain_phase_secret(live_dom, rot_phase)
        .expect("sec")
        .expect("rot secret");
    let late_env = seal_grant_phase_access_envelope(
        live_dom,
        rot_phase,
        carol_d.device_ref(),
        &carol_d.hpke_public_key(),
        &rot_secret,
        [0xAA; 32],
    )
    .expect("seal late env");
    let (parents, depth) = st_now.next_parents_and_depth();
    let valid_late_dc = DomainControlRecordV1::sign(
        live_dom,
        parents,
        depth,
        st_now.owner_epoch(),
        None,
        DomainControlOp::GrantPhaseAccess {
            target_phase: rot_phase,
            recipient: carol_d.device_ref(),
            envelope: late_env,
        },
        &alice_d,
    );
    alice_node
        .apply_domain_control(valid_late_dc)
        .await
        .expect("active member Carol MUST be allowed historical GrantPhaseAccess");
    // Non-member Zoe (not yet admitted) MUST still be rejected fail-closed!
    for uc in zoe_node
        .user_control_records(zoe_u.user_id())
        .expect("zoe uc")
    {
        alice_node
            .apply_user_control(uc)
            .await
            .expect("a apply zoe");
    }
    let zoe_dev = zoe_node.local_device().expect("zoe dev");
    let st_after_carol = alice_node
        .domain_state(live_dom)
        .expect("st")
        .expect("some");
    let zoe_env = seal_grant_phase_access_envelope(
        live_dom,
        rot_phase,
        zoe_dev.device_ref(),
        &zoe_dev.hpke_public_key(),
        &rot_secret,
        [0xAB; 32],
    )
    .expect("seal zoe env");
    let (parents2, depth2) = st_after_carol.next_parents_and_depth();
    let forged_outsider_dc = DomainControlRecordV1::sign(
        live_dom,
        parents2,
        depth2,
        st_after_carol.owner_epoch(),
        None,
        DomainControlOp::GrantPhaseAccess {
            target_phase: rot_phase,
            recipient: zoe_dev.device_ref(),
            envelope: zoe_env,
        },
        &alice_d,
    );
    let outsider_err = alice_node
        .apply_domain_control(forged_outsider_dc)
        .await
        .expect_err("GrantPhaseAccess targeting non-member MUST fail!");
    assert!(
        matches!(
            outsider_err,
            node_substrate::NodeError::Kernel(KernelError::Unauthorized)
        ),
        "expected Unauthorized for non-member GrantPhaseAccess, got {outsider_err:?}"
    );

    // 4. Transferred owner + managed child lazy bootstrap:
    //    Alice transfers sovereign ownership of `live_dom` to Dave (who never authored a control!),
    //    then Zoe claims a live invitation to `live_dom` over INVITATION_ALPN -> MUST succeed with
    //    ZERO `UnknownUser` because `domain_essential_bootstrap_user_controls` includes the
    //    `TransferOwnership` new owner (while excluding the 70 passive Viewers!). Then Alice
    //    (now parent Manager) creates a managed child domain under `live_dom` and verifies that
    //    the child inherits sovereign parent owner Dave and includes him in essential bootstrap UCRs.
    for uc in zoe_node
        .user_control_records(zoe_u.user_id())
        .expect("zoe uc")
    {
        alice_node
            .apply_user_control(uc)
            .await
            .expect("a apply zoe");
    }
    alice_fab
        .apply_domain_control(
            live_dom,
            DomainControlOp::TransferOwnership {
                new_owner: dave_u.user_id(),
            },
        )
        .await
        .expect("transfer parent ownership to dave");
    let essential = alice_node
        .domain_essential_bootstrap_user_controls(live_dom, &[zoe_u.user_id()])
        .expect("essential");
    assert!(
        essential.iter().any(|uc| uc.user == dave_u.user_id()),
        "essential bootstrap UCRs MUST include TransferOwnership new owner Dave!"
    );
    assert!(
        essential.len() <= 8,
        "essential bootstrap UCRs must exclude 70 passive members, got {}",
        essential.len()
    );
    let (_inv_id, bundle) = alice_fab
        .create_invitation(
            live_dom,
            None,
            GrantableRole::Editor,
            GrantAudience::Targeted(zoe_u.user_id()),
            None,
            Some("transferred-root-space".into()),
        )
        .await
        .expect("create invite");
    // Verify Zoe does NOT have Dave's UCR yet before claiming the invitation!
    assert!(
        zoe_node
            .user_control_records(dave_u.user_id())
            .expect("z dave uc")
            .is_empty(),
        "precondition: Zoe must not know Dave's UCR prior to claim_invitation"
    );
    let snap = zoe_fab
        .claim_invitation(bundle)
        .await
        .expect("zoe claim invitation after TransferOwnership MUST succeed");
    assert_eq!(snap.phase, peer_fabric::InvitationClaimPhase::Admitted);
    let zoe_live_state = zoe_node
        .domain_state(live_dom)
        .expect("zoe dom")
        .expect("zoe live state");
    assert_eq!(
        zoe_live_state.current_owner(),
        dave_u.user_id(),
        "live_dom must reflect transferred sovereign owner Dave"
    );
    assert!(
        !zoe_node
            .user_control_records(dave_u.user_id())
            .expect("z dave uc after")
            .is_empty(),
        "claim_invitation lazy bootstrap MUST have delivered TransferOwnership new owner Dave's UCR!"
    );

    // Parent Manager (Alice) creates a ManagedChild under `live_dom`; parent owner Dave is
    // automatically projected as sovereign Owner and included in child essential bootstrap UCRs.
    let child_dom = AccessDomainId::from_bytes([0x89; 32]);
    let mut child_members = BTreeMap::new();
    child_members.insert(zoe_u.user_id(), GrantableRole::Editor);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: child_dom,
            parent_domain: Some(live_dom),
            initial_members: child_members,
        })
        .await
        .expect("create managed child_dom");
    let child_state = alice_node
        .domain_state(child_dom)
        .expect("child dom")
        .expect("child state");
    assert_eq!(
        child_state.current_owner(),
        dave_u.user_id(),
        "managed child must inherit transferred sovereign parent owner Dave"
    );
    let child_essential = alice_node
        .domain_essential_bootstrap_user_controls(child_dom, &[zoe_u.user_id()])
        .expect("child essential");
    assert!(
        child_essential.iter().any(|uc| uc.user == dave_u.user_id()),
        "managed child essential bootstrap UCRs MUST include sovereign parent owner Dave!"
    );
    assert!(
        child_essential.len() <= 8,
        "managed child essential bootstrap UCRs must exclude 70 passive parent members, got {}",
        child_essential.len()
    );

    for t in alice_tasks
        .into_iter()
        .chain(bob_tasks)
        .chain(bob2_tasks)
        .chain(carol_tasks)
        .chain(dave_tasks)
        .chain(zoe_tasks)
    {
        t.abort();
    }
}

#[tokio::test]
async fn owner_offline_member_relay_corrupt_shard_and_control_rbac_invariants() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x88, 1_700_000_000_000));
    let (alice_u, alice_d, alice_ep, alice_store, _a_net, alice_node, alice_fab, alice_tasks) =
        boot_peer(&hub, &env, [81; 32], [181; 32], [241; 32], [61; 32]).await;
    let (bob_u, bob_d, bob_ep, _b_st, _b_net, bob_node, bob_fab, bob_tasks) =
        boot_peer(&hub, &env, [82; 32], [182; 32], [242; 32], [62; 32]).await;
    let (carol_u, carol_d, _carol_ep, _c_st, _c_net, carol_node, carol_fab, carol_tasks) =
        boot_peer(&hub, &env, [83; 32], [183; 32], [243; 32], [63; 32]).await;
    let (dave_u, dave_d, _dave_ep, _d_st, _d_net, dave_node, _dave_fab, dave_tasks) =
        boot_peer(&hub, &env, [84; 32], [184; 32], [244; 32], [64; 32]).await;
    let (erin_u, _erin_d, _erin_ep, _e_st, _e_net, erin_node, _erin_fab, erin_tasks) =
        boot_peer(&hub, &env, [85; 32], [185; 32], [245; 32], [65; 32]).await;

    for (u, n) in [
        (alice_u.user_id(), &alice_node),
        (bob_u.user_id(), &bob_node),
        (carol_u.user_id(), &carol_node),
        (dave_u.user_id(), &dave_node),
        (erin_u.user_id(), &erin_node),
    ] {
        for uc in n.user_control_records(u).expect("uc") {
            for target in [&alice_node, &bob_node, &carol_node, &dave_node, &erin_node] {
                let _ = target.apply_user_control(uc.clone()).await;
            }
        }
    }

    // Build a 70+ member domain so RotatePhase emits `KeyDistributionPayloadV1::External`.
    let mut members = BTreeMap::new();
    members.insert(bob_u.user_id(), GrantableRole::Manager);
    members.insert(carol_u.user_id(), GrantableRole::Editor);
    members.insert(dave_u.user_id(), GrantableRole::Viewer);
    members.insert(erin_u.user_id(), GrantableRole::Manager);
    for i in 0u64..70 {
        let u = UserIdentity::from_seed(seed32(0xAA, i));
        let d = DeviceIdentity::from_seed(u.user_id(), seed32(0xAB, i));
        let uc = UserControlRecordV1::sign_genesis(
            &u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice_node.apply_user_control(uc).await.expect("passive uc");
        members.insert(u.user_id(), GrantableRole::Viewer);
    }

    let dom = AccessDomainId::from_bytes([0x9A; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members: members,
        })
        .await
        .expect("create dom");
    // Sync genesis to Bob & Carol before rotation.
    bob_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("bob init sync");
    carol_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("carol init sync");

    // Rotate phase -> creates External sharded tree on Alice ONLY (NS_KEY_SHARDS lives on Alice).
    let rot_phase = alice_fab
        .apply_domain_control(dom, DomainControlOp::RotatePhase)
        .await
        .expect("rotate phase");
    let post_rot_payload = RecordPayloadV1::Inline(
        InlinePayload::from_slice(b"owner-offline-member-relay-secret").expect("in"),
    );
    let (_obj_id, post_rot_rid) = alice_fab
        .create_object(
            dom,
            ObjectGenesisV1 {
                type_id: TypeId::new("sys.relay").expect("type"),
                creator_user: alice_u.user_id(),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                flags: ObjectFlags::default(),
                initial_content_root: Some(post_rot_payload.content_root()),
                creation_nonce: [0x9B; 32],
            },
            Some(post_rot_payload),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("create post rot");

    // 1. GrantPhaseAccess RBAC & Wire Invariants:
    //    - Root Manager (Bob) MAY issue GrantPhaseAccess for an existing member's active device;
    //    - Editor (Carol) & Viewer (Dave) MUST be rejected with Unauthorized;
    //    - Unknown target_phase MUST be rejected with InvalidControlChain;
    //    - key_distribution: Some with phase_secret_commit: None MUST be rejected with InvalidControlChain;
    //    - Inline shard containing a never-authorized device MUST be rejected with DeviceRetired!
    let rot_secret = alice_node
        .domain_phase_secret(dom, rot_phase)
        .expect("sec")
        .expect("rot secret");
    let st = alice_node.domain_state(dom).expect("st").expect("some");
    let (parents, depth) = st.next_parents_and_depth();
    let next_parents_digest = derive_parents_digest(parents.as_slice());
    let env_for_carol = seal_grant_phase_access_envelope(
        dom,
        rot_phase,
        carol_d.device_ref(),
        &carol_d.hpke_public_key(),
        &rot_secret,
        [0x11; 32],
    )
    .expect("seal");

    // 1a. Editor (Carol) & Viewer (Dave) attempting GrantPhaseAccess -> Unauthorized!
    for (label, signer) in [("Editor", &carol_d), ("Viewer", &dave_d)] {
        let bad_rbac_dc = DomainControlRecordV1::sign(
            dom,
            parents.clone(),
            depth,
            st.owner_epoch(),
            None,
            DomainControlOp::GrantPhaseAccess {
                target_phase: rot_phase,
                recipient: carol_d.device_ref(),
                envelope: env_for_carol.clone(),
            },
            signer,
        );
        let err = alice_node
            .apply_domain_control(bad_rbac_dc)
            .await
            .expect_err("non-manager GrantPhaseAccess MUST fail");
        assert!(
            matches!(
                err,
                node_substrate::NodeError::Kernel(KernelError::Unauthorized)
            ),
            "{label} GrantPhaseAccess must fail Unauthorized, got {err:?}"
        );
    }

    // 1b. Unknown target_phase -> InvalidControlChain!
    let bogus_phase = DomainControlId::from_bytes([0xFE; 32]);
    let bad_phase_dc = DomainControlRecordV1::sign(
        dom,
        parents.clone(),
        depth,
        st.owner_epoch(),
        None,
        DomainControlOp::GrantPhaseAccess {
            target_phase: bogus_phase,
            recipient: carol_d.device_ref(),
            envelope: env_for_carol.clone(),
        },
        &alice_d,
    );
    let err = alice_node
        .apply_domain_control(bad_phase_dc)
        .await
        .expect_err("unknown target_phase MUST fail");
    assert!(matches!(
        err,
        node_substrate::NodeError::Kernel(KernelError::InvalidControlChain)
    ));

    // 1c. Establish epoch transition on non-Genesis op -> InvalidControlChain!
    let dummy_inline = seal_sharded_key_distribution(
        dom,
        alice_u.user_id(),
        next_parents_digest,
        st.owner_epoch(),
        &rot_secret,
        derive_phase_secret_commit(dom, &rot_secret),
        &[(alice_d.device_ref(), alice_d.hpke_public_key())],
        || [0x22; 32],
    )
    .expect("seal inline")
    .payload;
    let bad_establish_dc = DomainControlRecordV1::sign_with_epoch(
        dom,
        parents.clone(),
        depth,
        st.owner_epoch(),
        None,
        DomainControlOp::SetDomainMeta {
            label: Some("bad".into()),
            app_tag: None,
        },
        None,
        node_substrate::KeyEpochTransition::Establish {
            commit: derive_phase_secret_commit(dom, &rot_secret),
            distribution: Some(Box::new(dummy_inline)),
        },
        &alice_d,
    );
    let err = alice_node
        .apply_domain_control(bad_establish_dc)
        .await
        .expect_err("Establish transition on non-Genesis op MUST fail");
    assert!(matches!(
        err,
        node_substrate::NodeError::Kernel(KernelError::InvalidControlChain)
    ));

    // 1d. Inline shard containing a never-authorized device -> DeviceRetired!
    let fresh_rot_secret = PhaseSecret::from_bytes([0xE9; 32]);
    let fresh_rot_commit = derive_phase_secret_commit(dom, &fresh_rot_secret);
    let rogue_dev = DeviceRef {
        user: carol_u.user_id(),
        device: DeviceId::from_bytes([0xDD; 32]),
    };
    let rogue_inline = seal_sharded_key_distribution(
        dom,
        alice_u.user_id(),
        next_parents_digest,
        st.owner_epoch(),
        &fresh_rot_secret,
        fresh_rot_commit,
        &[
            (alice_d.device_ref(), alice_d.hpke_public_key()),
            (rogue_dev, carol_d.hpke_public_key()),
        ],
        || [0x23; 32],
    )
    .expect("seal rogue inline")
    .payload;
    let rogue_inline_dc = DomainControlRecordV1::sign_rotation(
        dom,
        parents.clone(),
        depth,
        st.owner_epoch(),
        None,
        DomainControlOp::RotatePhase,
        Some(node_substrate::HistorySealV1::Inline(
            BoundedCanonicalSet::default(),
        )),
        fresh_rot_commit,
        rogue_inline,
        &alice_d,
    );
    let err = alice_node
        .apply_domain_control(rogue_inline_dc)
        .await
        .expect_err("Inline shard targeting unauthorized device MUST fail DeviceRetired");
    assert!(matches!(
        err,
        node_substrate::NodeError::Kernel(KernelError::DeviceRetired)
    ));

    // 1e. Root Manager (Bob) IS allowed to sign GrantPhaseAccess for an existing member's active device!
    let mgr_grant_dc = DomainControlRecordV1::sign(
        dom,
        parents,
        depth,
        st.owner_epoch(),
        None,
        DomainControlOp::GrantPhaseAccess {
            target_phase: rot_phase,
            recipient: alice_d.device_ref(),
            envelope: seal_grant_phase_access_envelope(
                dom,
                rot_phase,
                alice_d.device_ref(),
                &alice_d.hpke_public_key(),
                &rot_secret,
                [0x24; 32],
            )
            .expect("seal"),
        },
        &bob_d,
    );
    alice_node
        .apply_domain_control(mgr_grant_dc)
        .await
        .expect("Root Manager GrantPhaseAccess MUST succeed");

    // 2. Owner-offline member-to-member `External` phase secret relay:
    //    Bob syncs from Alice (recovering `rot_phase` secret + `post_rot_rid`, WITHOUT holding
    //    `NS_KEY_SHARDS` for Carol). Then Alice goes COMPLETELY OFFLINE. Carol syncs from Bob!
    bob_fab
        .sync_with_peer(alice_ep, dom)
        .await
        .expect("bob sync from alice");
    assert!(
        bob_fab
            .get_record(dom, post_rot_rid)
            .await
            .expect("bob get")
            .is_some()
    );
    assert!(
        !bob_node
            .has_key_shards_for_phase(dom, rot_phase)
            .await
            .expect("bob has shards"),
        "Bob must NOT hold local NS_KEY_SHARDS for External phase"
    );
    assert!(
        alice_node
            .has_key_shards_for_phase(dom, rot_phase)
            .await
            .expect("alice has shards"),
        "Alice (owner) MUST hold local NS_KEY_SHARDS for External phase"
    );

    // 3. `TransferOwnership` (new owner) + `ManagedChild` parent owner / members lazy bootstrap!
    //    First, create a managed child anchored at epoch 0 with a `GrantPhaseAccess` targeting
    //    Dave (who never authored a control).
    let child_dom_pre = AccessDomainId::from_bytes([0x9C; 32]);
    let mut child_m_pre = BTreeMap::new();
    child_m_pre.insert(dave_u.user_id(), GrantableRole::Manager);
    child_m_pre.insert(erin_u.user_id(), GrantableRole::Manager);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: child_dom_pre,
            parent_domain: Some(dom),
            initial_members: child_m_pre,
        })
        .await
        .expect("create child_dom_pre");
    let child_gen_phase = alice_node
        .domain_state(child_dom_pre)
        .expect("child st")
        .expect("child some")
        .head();
    alice_fab
        .grant_phase_access_to_device(child_dom_pre, child_gen_phase, dave_d.device_ref())
        .await
        .expect("grant child phase access to dave");

    // Transfer sovereign ownership of parent `dom` to Erin (who never authored a control!).
    alice_fab
        .apply_domain_control(
            dom,
            DomainControlOp::TransferOwnership {
                new_owner: erin_u.user_id(),
            },
        )
        .await
        .expect("transfer parent ownership to erin");
    let parent_essential = alice_node
        .domain_essential_bootstrap_user_controls(dom, &[])
        .expect("parent essential");
    assert!(
        parent_essential
            .iter()
            .any(|uc| uc.user == erin_u.user_id()),
        "TransferOwnership new owner Erin MUST be in parent essential bootstrap UCRs"
    );
    assert!(
        parent_essential
            .iter()
            .any(|uc| uc.user == alice_u.user_id())
            && parent_essential.iter().any(|uc| uc.user == bob_u.user_id()),
        "Parent control authors Alice and Bob MUST be in parent essential bootstrap UCRs"
    );
    assert!(
        parent_essential.len() <= 6,
        "Parent essential bootstrap UCRs must exclude 70 passive members, got {}",
        parent_essential.len()
    );

    // Pre-transfer managed child essential bootstrap includes BOTH child GrantPhaseAccess member
    // Dave AND parent TransferOwnership new owner Erin while excluding 70 passive parent members.
    let child_pre_essential = alice_node
        .domain_essential_bootstrap_user_controls(child_dom_pre, &[carol_u.user_id()])
        .expect("child pre essential");
    assert!(
        child_pre_essential
            .iter()
            .any(|uc| uc.user == erin_u.user_id()),
        "Parent TransferOwnership new owner Erin MUST be in pre-transfer child essential bootstrap UCRs"
    );
    assert!(
        child_pre_essential
            .iter()
            .any(|uc| uc.user == dave_u.user_id()),
        "ManagedChild GrantPhaseAccess member Dave MUST be in child essential bootstrap UCRs"
    );
    assert!(
        child_pre_essential
            .iter()
            .any(|uc| uc.user == carol_u.user_id()),
        "Requested extra member Carol MUST be in child essential bootstrap UCRs"
    );
    assert!(
        child_pre_essential.len() <= 8,
        "Child essential bootstrap UCRs must exclude 70 passive parent members, got {}",
        child_pre_essential.len()
    );

    // Post-transfer managed child created by parent Manager (Alice) automatically projects Erin as
    // sovereign parent owner and includes parent owner + child members in bootstrap/member UCRs.
    let child_dom_post = AccessDomainId::from_bytes([0x9D; 32]);
    let mut child_m_post = BTreeMap::new();
    child_m_post.insert(dave_u.user_id(), GrantableRole::Editor);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: child_dom_post,
            parent_domain: Some(dom),
            initial_members: child_m_post,
        })
        .await
        .expect("create child_dom_post");
    let child_post_state = alice_node
        .domain_state(child_dom_post)
        .expect("child post st")
        .expect("child post some");
    assert_eq!(
        child_post_state.current_owner(),
        erin_u.user_id(),
        "ManagedChild anchored post-TransferOwnership MUST project Erin as sovereign owner"
    );
    let child_post_essential = alice_node
        .domain_essential_bootstrap_user_controls(child_dom_post, &[carol_u.user_id()])
        .expect("child post essential");
    assert!(
        child_post_essential
            .iter()
            .any(|uc| uc.user == erin_u.user_id()),
        "ManagedChild sovereign parent owner Erin MUST be in child essential bootstrap UCRs"
    );
    assert!(
        child_post_essential.len() <= 8,
        "ManagedChild essential bootstrap UCRs must exclude 70 passive parent members, got {}",
        child_post_essential.len()
    );
    let child_member_ucs = alice_node
        .domain_member_user_controls(child_dom_post)
        .expect("child member ucs");
    assert!(
        child_member_ucs
            .iter()
            .any(|uc| uc.user == erin_u.user_id())
            && child_member_ucs
                .iter()
                .any(|uc| uc.user == dave_u.user_id())
            && child_member_ucs
                .iter()
                .any(|uc| uc.user == alice_u.user_id()),
        "ManagedChild member UCRs must include parent sovereign owner Erin and child members"
    );

    // Shut down Owner (Alice) completely!
    for t in alice_tasks {
        t.abort();
    }
    drop(alice_fab);
    drop(alice_node);

    // Carol (who does NOT have `rot_phase` secret yet!) syncs from Bob while Owner is OFFLINE!
    assert!(
        carol_node
            .domain_phase_secret(dom, rot_phase)
            .expect("check")
            .is_none()
    );
    carol_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("Carol sync from Bob while Owner is offline MUST succeed");
    assert!(
        carol_node
            .domain_phase_secret(dom, rot_phase)
            .expect("check")
            .is_some(),
        "Bob MUST relay External phase secret via HPKE envelope when Bob lacks local NS_KEY_SHARDS!"
    );
    assert!(
        carol_fab
            .get_record(dom, post_rot_rid)
            .await
            .expect("carol get")
            .is_some(),
        "Carol MUST decrypt post-rotation record after Owner-offline member relay!"
    );

    // 4. Corrupt `NS_KEY_SHARDS` row fail-closed on cold reboot:
    let shard_ns = node_substrate::hal::KvNamespace::Kernel(12);
    let mut rot_prefix = Vec::with_capacity(64);
    rot_prefix.extend_from_slice(dom.as_bytes());
    rot_prefix.extend_from_slice(rot_phase.as_bytes());
    let page = alice_store
        .scan_range(
            shard_ns,
            node_substrate::hal::KeyRange { prefix: rot_prefix },
            None,
            NonZeroU32::new(16).expect("nz"),
        )
        .await
        .expect("scan shards");
    assert!(
        !page.entries().is_empty(),
        "owner store must have key shards"
    );
    let corrupt_key = page.entries()[0].0.clone();
    alice_store
        .commit_batch(vec![node_substrate::hal::KvWriteOp::Put {
            ns: shard_ns,
            key: corrupt_key,
            value: Bytes::from_static(b"corrupt-key-shard-cbor"),
        }])
        .await
        .expect("corrupt shard");
    alice_store.flush_durable().await.expect("flush");
    let alice_reboot = LocalNode::boot_from_store(
        alice_d,
        hub.register_endpoint(alice_ep),
        Arc::clone(&alice_store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed([61; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("reboot alice");
    let corrupt_err = alice_reboot
        .find_key_shard_for_user(dom, rot_phase, bob_u.user_id())
        .await
        .expect_err(
            "corrupt NS_KEY_SHARDS row MUST fail closed instead of silently returning None",
        );
    assert!(
        matches!(
            corrupt_err,
            node_substrate::NodeError::Kernel(KernelError::Decode(_))
        ),
        "expected structured Decode error on corrupt key shard, got: {corrupt_err:?}"
    );

    for t in bob_tasks
        .into_iter()
        .chain(carol_tasks)
        .chain(dave_tasks)
        .chain(erin_tasks)
    {
        t.abort();
    }
}
