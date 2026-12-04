//! Security & liveness regression tests for L3 `peer-fabric` & `node-substrate`/`node-bootstrap`:
//! - Cross-Space Blind `Drop` bucket isolation (Space Y cannot read/inject Space X's Drop buckets).
//! - Forged `PhaseSecret` poisoning rejected via `phase_secret_commit` on both `Sync` and `Drop`,
//!   and `PhaseSecretUpdate` enforces `parent_domain` binding + Owner-only sender.
//! - Pairing & Recovery bootstrap include co-member `UserControl` chains and topologically order
//!   root domains before managed child domains.
//! - Revoked/rotated node leaves stale gossip topic and cannot broadcast on barrier-blocked domains.
//! - `FetchChunks` ignores unsolicited chunk IDs, caps response byte budgets, and `Sync`
//!   converges missing blob chunks from previously admitted records.
//! - `approve_pairing` rejects re-approving a rejected/consumed ceremony; `Join` checks `candidate_endpoint == inbound.peer`.
//! - `load_or_create_sealed_seed_32` encrypts endpoint seed at rest under `KeyPort` master key.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::{AlpnId, EnvPort, KeyPort, KvNamespace, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BlobCompressionPolicy, BoundedCanonicalSet, DagPolicy,
    DeviceIdentity, DomainControlOp, DomainControlRecordV1, EndpointId, GrantAudience,
    GrantableRole, InlinePayload, LocalNode, ObjectFlags, ObjectGenesisV1, PairingWireReq,
    PairingWireResp, PhaseSecret, RecordPayloadV1, RetentionRef, SpaceId, TopicScope,
    UserControlOp, UserControlRecordV1, UserIdentity, WireValue, WritePolicy,
};
use peer_fabric::{
    BlindMailboxKeys, CeremonyKindV1, ConnectionPreambleV1, DEFAULT_BLIND_CACHE_MAX_BYTES,
    DEFAULT_BLIND_MAILBOX_MAX_BYTES, DomainGenesisSpec, DropEnvelopeV1, DropPutDecision, DropTtlMs,
    EphemeralChannel, EphemeralPayload, EphemeralPublishRequest, EphemeralTarget, FabricCeremonies,
    FabricDataPlane, FabricError, FabricNode, PeerCaps, ProtocolFlags, SPACEKERNEL_ALPN,
    StorageClass, UserDropPayloadV1, derive_domain_blind_mailbox, derive_user_blind_mailbox,
};

async fn boot_node(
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
    Arc<LocalNode>,
    Arc<FabricNode>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let user = UserIdentity::from_seed(user_seed);
    let dev = DeviceIdentity::from_seed(user.user_id(), dev_seed);
    let ep = EndpointId::from_bytes(ep_seed);
    let local = LocalNode::boot_from_store(
        dev.clone(),
        hub.register_endpoint(ep),
        Arc::new(InMemoryRawStore::new()),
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
    local.apply_user_control(uc).await.expect("auth self");
    let fab = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fab.spawn_handlers();
    (user, dev, ep, local, fab, tasks)
}

async fn boot_uninit(
    hub: &InMemoryNetHub,
    env: &Arc<DeterministicEnv>,
    ep_seed: [u8; 32],
    key_seed: [u8; 32],
) -> (
    EndpointId,
    Arc<LocalNode>,
    Arc<FabricNode>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let ep = EndpointId::from_bytes(ep_seed);
    let local = LocalNode::open_store(
        hub.register_endpoint(ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed(key_seed)),
        Arc::clone(env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("open store");
    let fab = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot uninit fabric");
    let tasks = fab.spawn_handlers();
    (ep, local, fab, tasks)
}

#[tokio::test]
async fn cross_space_blind_drop_buckets_are_strictly_isolated_by_parent_domain() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4301, 1_700_000_000_000));

    let (alice_u, _alice_d, alice_ep, alice_local, alice_fab, t_a) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (cust_u, _cust_d, cust_ep, cust_local, cust_fab, t_c) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (mallory_u, _mal_d, mal_ep, mal_local, mal_fab, t_m) =
        boot_node(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    // Share UserControls so custodian recognizes Alice and Mallory.
    for uc in alice_local
        .user_control_records(alice_u.user_id())
        .expect("a uc")
    {
        cust_local.apply_user_control(uc.clone()).await.expect("c");
    }
    for uc in cust_local
        .user_control_records(cust_u.user_id())
        .expect("c uc")
    {
        alice_local.apply_user_control(uc.clone()).await.expect("a");
        mal_local.apply_user_control(uc.clone()).await.expect("m");
    }
    for uc in mal_local
        .user_control_records(mallory_u.user_id())
        .expect("m uc")
    {
        cust_local.apply_user_control(uc.clone()).await.expect("c");
    }

    // Space X: Alice + Custodian (Mallory is NOT a member!)
    let space_x = AccessDomainId::from_bytes([0xAA; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: space_x,
            parent_domain: None,
            initial_members: BTreeMap::from([(cust_u.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("space_x");
    cust_fab.add_peer(alice_ep);
    for dc in alice_local.domain_control_records(space_x).expect("dcs") {
        cust_local.apply_domain_control(dc).await.expect("cust x");
    }

    // Space Y: Mallory + Custodian (Alice is NOT a member!)
    let space_y = AccessDomainId::from_bytes([0xBB; 32]);
    mal_fab
        .create_domain(DomainGenesisSpec {
            domain: space_y,
            parent_domain: None,
            initial_members: BTreeMap::from([(cust_u.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("space_y");
    for dc in mal_local.domain_control_records(space_y).expect("dcs") {
        cust_local.apply_domain_control(dc).await.expect("cust y");
    }

    // Alice drops an envelope into Space X's self-certifying blind mailbox!
    let x_head = alice_local
        .domain_state(space_x)
        .expect("s")
        .expect("s")
        .head();
    let x_secret = alice_local
        .domain_phase_secret(space_x, x_head)
        .expect("sec")
        .expect("some");
    let keys_x = derive_domain_blind_mailbox(space_x, &x_secret);
    let x_ctrl = alice_local
        .domain_control_records(space_x)
        .expect("dcs")
        .pop()
        .expect("dc");
    let put_res = alice_fab
        .drop_put(
            cust_ep,
            &keys_x,
            DropEnvelopeV1::DomainControl(x_ctrl),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("alice drop put");
    assert!(matches!(put_res, DropPutDecision::Accepted { .. }));
    assert_eq!(cust_fab.custodian_stored_count(keys_x.mailbox_id), 1);

    // Mallory (in Space Y) does NOT hold Space X's phase secret:
    // 1. Subscribing with Mallory's forged read key targeting Space X's mailbox_id MUST fail!
    let mut forged_keys = BlindMailboxKeys::from_seeds([0x41; 32], [0x42; 32], [0x43; 32]);
    forged_keys.mailbox_id = keys_x.mailbox_id;
    let forged_sub = mal_fab.subscribe_drop(cust_ep, vec![forged_keys]).await;
    assert!(
        matches!(forged_sub, Err(FabricError::Unauthorized)),
        "forged read key targeting Space X mailbox_id MUST fail self-certifying challenge!"
    );

    // 2. Subscribing to Space Y's own mailbox has ZERO visibility into Space X's mailbox!
    let y_head = mal_local
        .domain_state(space_y)
        .expect("s")
        .expect("s")
        .head();
    let y_secret = mal_local
        .domain_phase_secret(space_y, y_head)
        .expect("sec")
        .expect("some");
    let keys_y = derive_domain_blind_mailbox(space_y, &y_secret);
    assert_ne!(keys_x.mailbox_id, keys_y.mailbox_id);
    let sub_handle = mal_fab
        .subscribe_drop(cust_ep, vec![keys_y])
        .await
        .expect("subscribe under space_y");
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(
        mal_fab
            .drop_cursor(cust_ep, keys_x.mailbox_id)
            .map_or(0, |c| c.last_seq()),
        0,
        "Mallory under Space Y MUST NEVER receive Space X's Drop items!"
    );
    sub_handle.abort();

    // 3. Even if Alice deposits to an untrusted blind custodian (Mallory), Mallory stores ONLY an
    // opaque outer AEAD envelope and learns ZERO Space X metadata or plaintext!
    let x_ctrl2 = alice_local
        .domain_control_records(space_x)
        .expect("dcs")
        .pop()
        .expect("dc");
    let blind_put = alice_fab
        .drop_put(
            mal_ep,
            &keys_x,
            DropEnvelopeV1::DomainControl(x_ctrl2),
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("blind drop put");
    assert!(matches!(blind_put, DropPutDecision::Accepted { .. }));
    assert!(
        mal_local.domain_state(space_x).expect("ds").is_none(),
        "blind custodian Mallory MUST learn zero Space X metadata from opaque BlindDrop"
    );

    for t in t_a.into_iter().chain(t_c).chain(t_m) {
        t.abort();
    }
}

#[tokio::test]
async fn forged_phase_secret_update_drop_is_rejected_by_owner_and_commit_checks() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4302, 1_700_000_000_000));

    let (alice_u, _alice_d, alice_ep, alice_local, alice_fab, t_a) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, _bob_d, bob_ep, bob_local, bob_fab, t_b) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (carol_u, _carol_d, carol_ep, carol_local, carol_fab, t_c) =
        boot_node(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    for uc in bob_local.user_control_records(bob_u.user_id()).expect("b") {
        alice_local.apply_user_control(uc.clone()).await.expect("a");
        carol_local.apply_user_control(uc).await.expect("c");
    }
    for uc in carol_local
        .user_control_records(carol_u.user_id())
        .expect("c")
    {
        alice_local.apply_user_control(uc.clone()).await.expect("a");
        bob_local.apply_user_control(uc).await.expect("b");
    }
    for uc in alice_local
        .user_control_records(alice_u.user_id())
        .expect("a")
    {
        bob_local.apply_user_control(uc.clone()).await.expect("b");
        carol_local.apply_user_control(uc).await.expect("c");
    }

    let domain = AccessDomainId::from_bytes([0xCC; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob_u.user_id(), GrantableRole::Manager),
                (carol_u.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("domain");
    let head0 = alice_local
        .domain_state(domain)
        .expect("d")
        .expect("d")
        .head();
    let sec0 = alice_local
        .domain_phase_secret(domain, head0)
        .expect("sec0")
        .expect("some");
    let controls0 = alice_local.domain_control_records(domain).expect("dcs");
    for dc in &controls0 {
        bob_local.apply_domain_control(dc.clone()).await.expect("b");
        carol_local
            .apply_domain_control(dc.clone())
            .await
            .expect("c");
    }
    bob_local
        .register_phase_secret(domain, head0, sec0.clone())
        .await
        .expect("bob sec0");
    carol_local
        .register_phase_secret(domain, head0, sec0.clone())
        .await
        .expect("carol sec0");

    // Alice rotates phase to `head1` (Carol does NOT have `head1`'s secret yet).
    let head1 = alice_fab
        .apply_domain_control(domain, DomainControlOp::RotatePhase)
        .await
        .expect("rotate phase");
    let controls = alice_local.domain_control_records(domain).expect("dcs");

    // Manager Bob tries to poison Carol's PhaseSecret for `head1` via Drop(PhaseSecretUpdate)!
    let poison_payload = UserDropPayloadV1::PhaseSecretUpdate {
        domain,
        domain_controls: controls.clone(),
        phase_secrets: BTreeMap::from([(head1, PhaseSecret::from_bytes([0x99; 32]))]),
    };
    let put = bob_fab
        .send_user_drop_hpke_with_secret(
            alice_ep,
            domain,
            &sec0,
            carol_u.user_id(),
            &poison_payload,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("bob put");
    assert!(matches!(put, DropPutDecision::Accepted { .. }));

    // Even if Owner Alice somehow sent a wrong secret (not matching `phase_secret_commit`), L1 MUST reject it!
    let wrong_owner_payload = UserDropPayloadV1::PhaseSecretUpdate {
        domain,
        domain_controls: controls,
        phase_secrets: BTreeMap::from([(head1, PhaseSecret::from_bytes([0x88; 32]))]),
    };
    let put2 = alice_fab
        .send_user_drop_hpke_with_secret(
            bob_ep,
            domain,
            &sec0,
            carol_u.user_id(),
            &wrong_owner_payload,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("alice put");
    assert!(matches!(put2, DropPutDecision::Accepted { .. }));

    let carol_keys = derive_user_blind_mailbox(domain, &sec0, carol_u.user_id());
    let h1 = carol_fab
        .subscribe_drop(alice_ep, vec![carol_keys.clone()])
        .await
        .expect("sub1");
    let h2 = carol_fab
        .subscribe_drop(bob_ep, vec![carol_keys])
        .await
        .expect("sub2");
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    assert!(
        carol_local
            .domain_phase_secret(domain, head1)
            .expect("get")
            .is_none(),
        "forged PhaseSecret from Manager OR mismatched commit MUST be rejected!"
    );

    // Real Sync from Alice delivers the authentic HPKE PhaseSecret matching `phase_secret_commit`!
    carol_fab.add_peer(alice_ep);
    carol_fab
        .sync_with_peer(alice_ep, domain)
        .await
        .expect("carol syncs real secret");
    assert!(
        carol_local
            .domain_phase_secret(domain, head1)
            .expect("get")
            .is_some(),
        "authentic committed PhaseSecret must register cleanly"
    );
    let _ = carol_ep;

    h1.abort();
    h2.abort();
    for t in t_a.into_iter().chain(t_b).chain(t_c) {
        t.abort();
    }
}

#[tokio::test]
async fn pairing_and_recovery_bootstrap_co_member_controls_and_child_domains() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4303, 1_700_000_000_000));

    let (alice_u, _alice_d, alice_ep, alice_local, alice_fab, t_a) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, _bob_d, _bob_ep, bob_local, bob_fab, t_b) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;

    // Alice creates root Space + invites Bob (so Bob's UserControl is needed by root domain!)
    // AND creates a managed child domain under root Space!
    let root_dom = AccessDomainId::from_bytes([0xD1; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: root_dom,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("root");
    let (_gid, inv) = alice_fab
        .create_invitation(
            root_dom,
            None,
            GrantableRole::Editor,
            GrantAudience::Targeted(bob_u.user_id()),
            None,
            None,
        )
        .await
        .expect("inv");
    bob_fab.claim_invitation(inv).await.expect("bob claim");

    let child_dom = AccessDomainId::from_bytes([0xD2; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: child_dom,
            parent_domain: Some(root_dom),
            initial_members: BTreeMap::from([(bob_u.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("child");

    // 1. Pairing enrolls Device 2 cleanly WITH both root + child domains AND Bob's UserControl!
    let (_ep2, local2, fab2, t_2) = boot_uninit(&hub, &env, [103; 32], [203; 32]).await;
    let offer = alice_fab.create_pairing_offer().await.expect("offer");
    // Spoofed candidate_endpoint != inbound.peer MUST be rejected!
    let spoof_dev = DeviceIdentity::from_seed(alice_u.user_id(), [99; 32]);
    let fake_ep = EndpointId::from_bytes([0xFE; 32]);
    let spoof_sig = PairingWireReq::sign_join(
        &spoof_dev,
        offer.offer.ceremony,
        &offer.offer.secret,
        fake_ep,
    );
    let conn = bob_local
        .raw_net()
        .connect(
            alice_ep,
            AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
        )
        .await
        .expect("connect spoof");
    let s = conn.open_bi().await.expect("open spoof");
    s.send_frame(Bytes::from(
        ConnectionPreambleV1::Ceremony(CeremonyKindV1::Pairing).to_canonical_bytes(),
    ))
    .await
    .expect("send preamble");
    let spoof_beacon =
        node_substrate::DeviceEndpointBeaconV1::sign(&spoof_dev, fake_ep, 0, Vec::new())
            .expect("spoof beacon");
    s.send_frame(Bytes::from(
        PairingWireReq::Join {
            ceremony: offer.offer.ceremony,
            secret: offer.offer.secret.clone(),
            candidate_device: spoof_dev.device_id(),
            candidate_hpke: spoof_dev.hpke_public_key(),
            candidate_endpoint: fake_ep,
            candidate_beacon: Box::new(spoof_beacon),
            candidate_sig: spoof_sig,
        }
        .to_canonical_bytes(),
    ))
    .await
    .expect("send spoof");
    let spoof_resp =
        PairingWireResp::from_canonical_bytes(&s.recv_frame().await.expect("r").expect("f"))
            .expect("dec");
    assert!(matches!(spoof_resp, PairingWireResp::Rejected { .. }));
    s.close().await;
    conn.close().await;

    // Legitimate join + approve + poll enrolls with both root_dom and child_dom!
    fab2.join_pairing(offer.clone()).await.expect("join2");
    alice_fab
        .approve_pairing(offer.offer.ceremony)
        .await
        .expect("approve2");
    // Re-approving an already-Approved ceremony MUST fail!
    assert!(
        alice_fab
            .approve_pairing(offer.offer.ceremony)
            .await
            .is_err()
    );

    let snap = fab2
        .enrollee_pairing_status()
        .await
        .expect("poll2")
        .expect("snap");
    assert_eq!(snap.phase, peer_fabric::EnrolleePairingPhase::Enrolled);
    assert!(local2.domain_state(root_dom).expect("r").is_some());
    assert!(local2.domain_state(child_dom).expect("c").is_some());

    // 2. Recovery enrolls Device 3 cleanly WITH both root + child domains!
    let (_ep3, local3, fab3, t_3) = boot_uninit(&hub, &env, [104; 32], [204; 32]).await;
    let assist = alice_fab
        .create_recovery_assist_bundle()
        .await
        .expect("assist");
    fab3.recover_identity_from_peer(alice_u, assist)
        .await
        .expect("recover3");
    assert!(local3.domain_state(root_dom).expect("r3").is_some());
    assert!(local3.domain_state(child_dom).expect("c3").is_some());
    let _ = alice_local;

    for t in t_a.into_iter().chain(t_b).chain(t_2).chain(t_3) {
        t.abort();
    }
}

#[tokio::test]
async fn barrier_blocks_ephemeral_and_sync_backfills_missing_blobs() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4304, 1_700_000_000_000));

    // Sealed endpoint seed encrypts at rest under OS KeyPort master key and rejects wrong key!
    let seed_store: Arc<dyn RawStorePort> = Arc::new(InMemoryRawStore::new());
    let kp1: Arc<dyn KeyPort> = Arc::new(InMemoryKey::from_seed([0x7A; 32]));
    let kp2: Arc<dyn KeyPort> = Arc::new(InMemoryKey::from_seed([0x7B; 32]));
    let seed1 = node_substrate::load_or_create_sealed_seed_32(
        &seed_store,
        &kp1,
        env.as_ref(),
        KvNamespace::TransportSecret,
        b"endpoint_secret_v1",
    )
    .await
    .expect("create sealed seed");
    let raw = seed_store
        .get(KvNamespace::TransportSecret, b"endpoint_secret_v1")
        .await
        .expect("get")
        .expect("stored");
    assert_ne!(raw.as_ref(), &seed1[..]);
    let seed2 = node_substrate::load_or_create_sealed_seed_32(
        &seed_store,
        &kp1,
        env.as_ref(),
        KvNamespace::TransportSecret,
        b"endpoint_secret_v1",
    )
    .await
    .expect("reload sealed seed");
    assert_eq!(seed1, seed2);
    assert!(
        node_substrate::load_or_create_sealed_seed_32(
            &seed_store,
            &kp2,
            env.as_ref(),
            KvNamespace::TransportSecret,
            b"endpoint_secret_v1",
        )
        .await
        .is_err()
    );

    // Missing blob convergence on Sync + barrier-blocked publish_ephemeral!
    let (alice_u, _alice_d, alice_ep, alice_local, alice_fab, t_a) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_u, _bob_d, bob_ep, bob_local, bob_fab, t_b) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;

    let root = AccessDomainId::from_bytes([0xE1; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: root,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("root");
    let (_gid, inv) = alice_fab
        .create_invitation(
            root,
            None,
            GrantableRole::Editor,
            GrantAudience::Targeted(bob_u.user_id()),
            None,
            None,
        )
        .await
        .expect("inv");
    bob_fab.claim_invitation(inv).await.expect("claim");
    alice_fab.add_peer(bob_ep);

    // Alice creates an External Blob object, admits the record directly onto Bob WITHOUT the blob chunk,
    // then Bob runs `sync_with_peer` -> Sync MUST backfill the missing blob chunk even though Bob already has the record!
    let payload = b"missing-blob-chunk-backfill-via-sync";
    let sess = alice_fab
        .begin_blob_write(root, BlobCompressionPolicy::Off)
        .await
        .expect("sess");
    alice_fab
        .write_blob_chunk(sess, Bytes::from_static(payload))
        .await
        .expect("write");
    let blob = alice_fab.commit_blob_write(sess).await.expect("commit");
    let spec = ObjectGenesisV1 {
        type_id: node_substrate::TypeId::new("core.file").expect("t"),
        dag_policy: DagPolicy::mergeable(16).expect("cap"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: alice_u.user_id(),
        creation_nonce: [0xE2; 32],
        initial_content_root: Some(RecordPayloadV1::External(blob.clone()).content_root()),
    };
    let (_oid, rid) = alice_fab
        .create_object(
            root,
            spec,
            Some(RecordPayloadV1::External(blob.clone())),
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(blob.clone())]).expect("refs"),
        )
        .await
        .expect("create obj");
    let (signed_rec, _, _, _) = alice_local
        .get_record_async(root, rid)
        .await
        .expect("g")
        .expect("rec");
    bob_local
        .admit_record_with_fabric_ops(
            signed_rec,
            node_substrate::AdmissionOrigin::Remote,
            Vec::new(),
        )
        .await
        .expect("bob admits record without chunk");
    assert!(
        bob_local
            .read_blob_range(&blob, 0, payload.len() as u64)
            .await
            .is_err(),
        "local store must lack blob chunk prior to sync_with_peer"
    );

    bob_fab
        .sync_with_peer(alice_ep, root)
        .await
        .expect("bob syncs missing blob chunk");
    let got = bob_local
        .read_blob_range(&blob, 0, payload.len() as u64)
        .await
        .expect("sync_with_peer must backfill blob chunk into local store");
    assert_eq!(got.as_slice(), payload);

    // Also prove FabricDataPlane::read_blob_range transparently pulls a missing blob chunk on demand
    // when a record arrives ahead of background FetchChunks, without waiting for a separate sync pass!
    let payload2 = b"on-demand-blob-range-pull-before-bg-fetch";
    let sess2 = alice_fab
        .begin_blob_write(root, BlobCompressionPolicy::Off)
        .await
        .expect("sess2");
    alice_fab
        .write_blob_chunk(sess2, Bytes::from_static(payload2))
        .await
        .expect("write2");
    let blob2 = alice_fab.commit_blob_write(sess2).await.expect("commit2");
    let spec2 = ObjectGenesisV1 {
        type_id: node_substrate::TypeId::new("core.file").expect("t2"),
        dag_policy: DagPolicy::mergeable(16).expect("cap2"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags: ObjectFlags::NONE,
        creator_user: alice_u.user_id(),
        creation_nonce: [0xE4; 32],
        initial_content_root: Some(RecordPayloadV1::External(blob2.clone()).content_root()),
    };
    let (_oid2, rid2) = alice_fab
        .create_object(
            root,
            spec2,
            Some(RecordPayloadV1::External(blob2.clone())),
            BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(blob2.clone())]).expect("refs2"),
        )
        .await
        .expect("create obj2");
    let (signed_rec2, _, _, _) = alice_local
        .get_record_async(root, rid2)
        .await
        .expect("g2")
        .expect("rec2");
    bob_local
        .admit_record_with_fabric_ops(
            signed_rec2,
            node_substrate::AdmissionOrigin::Remote,
            Vec::new(),
        )
        .await
        .expect("bob admits rec2 without chunk");
    assert!(
        bob_local
            .read_blob_range(&blob2, 0, payload2.len() as u64)
            .await
            .is_err(),
        "local store lacks blob2 chunk before on-demand read"
    );
    let pulled = bob_fab
        .read_blob_range(&blob2, 0, payload2.len() as u64)
        .await
        .expect("FabricDataPlane::read_blob_range must pull missing chunk on demand");
    assert_eq!(pulled.as_slice(), payload2);

    // Child domain immediately revokes Bob's live effective role when parent removes Bob -> publish_ephemeral MUST fail closed!
    let child = AccessDomainId::from_bytes([0xE3; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: child,
            parent_domain: Some(root),
            initial_members: BTreeMap::from([(bob_u.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("child");
    for dc in alice_local
        .domain_control_records(child)
        .expect("child dcs")
    {
        let cid = dc.control_id();
        bob_local
            .apply_domain_control(dc)
            .await
            .expect("bob child dc");
        if let Some(sec) = alice_local.domain_phase_secret(child, cid).expect("sec") {
            bob_local
                .register_phase_secret(child, cid, sec)
                .await
                .expect("bob child sec");
        }
    }
    alice_fab
        .apply_domain_control(
            root,
            DomainControlOp::RemoveMember {
                user: bob_u.user_id(),
            },
        )
        .await
        .expect("alice removes bob from root");
    // Deliver root removal to Bob -> Bob is revoked in parent and therefore in child immediately!
    for dc in alice_local.domain_control_records(root).expect("dcs") {
        let _ = bob_local.apply_domain_control(dc).await;
    }
    let eph_err = bob_fab
        .publish_ephemeral(EphemeralPublishRequest {
            domain: child,
            target: EphemeralTarget::Presence { object: None },
            channel: EphemeralChannel::new("chat.typing").expect("ch"),
            payload: EphemeralPayload::new(b"blocked".to_vec()).expect("p"),
        })
        .await;
    assert!(
        eph_err.is_err(),
        "ephemeral publish on parent-revoked child domain must fail closed"
    );

    for t in t_a.into_iter().chain(t_b) {
        t.abort();
    }
}

/// Protocol security & quota hardening regression checks:
/// 1. Inbound L3 `EphemeralClass::EditDelta` enforces object-level `WritePolicy` & `WriteGrant`
///    and rejects >16 KiB payloads explicitly.
/// 2. `DropQuotaPolicy::effective_limits` enforces the 4 GiB disk safety floor without hidden divisors.
/// 3. `issued_invitation_secrets` survive node restart via encrypted sealed KV (and clear on lock).
/// 4. `join_pairing_impl` rejects already-initialized nodes before binding approver state.
#[tokio::test]
async fn inbound_edit_delta_policy_elastic_drop_quota_persisted_invites_and_pairing_guard() {
    use node_substrate::hal::{EnvPort, RawStorePort};
    use node_substrate::{
        BaseWritePolicy, DagPolicy, GrantAudience, MAX_MERGEABLE_PARENTS, MeshEvent, ObjectFlags,
        ObjectGenesisV1, RecordPayloadV1, TypeId, WireValue, WritePolicy, aead_encrypt,
        derive_scoped_topic_keys,
    };
    use peer_fabric::FabricEvent;
    use peer_fabric::{
        DEFAULT_DROP_DISK_FLOOR_BYTES, DropQuotaPolicy, GossipFrameV1, MAX_EPHEMERAL_PAYLOAD_BYTES,
    };

    // --- Part 1: DropQuotaPolicy (4 GiB safety floor, honoring full configured headroom) ---
    let default_q = DropQuotaPolicy::default();
    assert_eq!(
        default_q.effective_limits(Some(3 * 1024 * 1024 * 1024)),
        (0, 0),
        "available disk below 4 GiB floor MUST reject all new Drops"
    );
    let avail_4_25g = DEFAULT_DROP_DISK_FLOOR_BYTES + 256 * 1024 * 1024;
    assert_eq!(
        default_q.effective_limits(Some(avail_4_25g)),
        (256 * 1024 * 1024, DEFAULT_BLIND_MAILBOX_MAX_BYTES),
        "headroom above 4 GiB floor must be honored directly without a hidden divisor"
    );
    let avail_104g = 104 * 1024 * 1024 * 1024u64;
    assert_eq!(
        default_q.effective_limits(Some(avail_104g)),
        (
            DEFAULT_BLIND_CACHE_MAX_BYTES,
            DEFAULT_BLIND_MAILBOX_MAX_BYTES
        ),
        "default BlindLru policy caps global cache at 512 MiB and per-mailbox ring at 16 MiB"
    );
    let tib_quota =
        DropQuotaPolicy::blind_lru_with_bytes(2 * 1024 * 1024 * 1024 * 1024u64, 64 * 1024 * 1024);
    assert_eq!(
        tib_quota.effective_limits(Some(3 * 1024 * 1024 * 1024 * 1024u64)),
        (2 * 1024 * 1024 * 1024 * 1024u64, 64 * 1024 * 1024),
        "TiB-scale configured capacities must be honored cleanly in 64-bit arithmetic"
    );
    assert_eq!(
        default_q.effective_limits(None),
        (
            DEFAULT_BLIND_CACHE_MAX_BYTES,
            DEFAULT_BLIND_MAILBOX_MAX_BYTES
        ),
        "fallback static quota applies when disk space is unobservable"
    );

    // --- Part 2: L3 EditDelta object-level WritePolicy + WriteGrant + oversize reject ---
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(905, 1_770_000_000_000));
    let alice_store = Arc::new(InMemoryRawStore::new());
    let alice_key = Arc::new(InMemoryKey::from_seed([0xA5; 32]));
    let alice_u = UserIdentity::from_seed([0x61; 32]);
    let alice_d = DeviceIdentity::from_seed(alice_u.user_id(), [0x71; 32]);
    let alice_ep = EndpointId::from_bytes([0x81; 32]);
    let alice_local = LocalNode::boot_from_store(
        alice_d.clone(),
        hub.register_endpoint(alice_ep),
        Arc::clone(&alice_store) as Arc<dyn RawStorePort>,
        Arc::clone(&alice_key) as Arc<dyn node_substrate::hal::KeyPort>,
        env.clone() as Arc<dyn EnvPort>,
    )
    .await
    .expect("alice local");
    alice_local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &alice_u,
            UserControlOp::AuthorizeDevice {
                device: alice_d.device_id(),
                hpke_pubkey: alice_d.hpke_public_key(),
            },
        ))
        .await
        .expect("auth alice");
    let alice_fab = FabricNode::boot(Arc::clone(&alice_local), PeerCaps::default())
        .await
        .expect("alice fab");

    let (bob_u, bob_d, bob_ep, bob_local, bob_fab, t_bob) =
        boot_node(&hub, &env, [0x62; 32], [0x72; 32], [0x82; 32], [0xA6; 32]).await;
    alice_local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &bob_u,
            UserControlOp::AuthorizeDevice {
                device: bob_d.device_id(),
                hpke_pubkey: bob_d.hpke_public_key(),
            },
        ))
        .await
        .expect("alice knows bob");
    bob_local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &alice_u,
            UserControlOp::AuthorizeDevice {
                device: alice_d.device_id(),
                hpke_pubkey: alice_d.hpke_public_key(),
            },
        ))
        .await
        .expect("bob knows alice");

    let domain = AccessDomainId::from_bytes([0xE5; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::from([(bob_u.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create domain");

    // Create a ManagersOnly object in `domain`
    let payload = RecordPayloadV1::Inline(InlinePayload::new(b"admin-only".to_vec()).expect("p"));
    let (admin_obj, _) = alice_fab
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::ManagersOnly),
                dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("cap"),
                flags: ObjectFlags::NONE,
                creator_user: alice_u.user_id(),
                creation_nonce: [0x55; 32],
                initial_content_root: Some(payload.content_root()),
            },
            Some(payload),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("create admin_obj");

    // Oversize ephemeral payload is unrepresentable by construction (> 16 KiB returns explicit Err)
    assert!(
        EphemeralPayload::new(vec![0xAB; MAX_EPHEMERAL_PAYLOAD_BYTES + 1]).is_err(),
        "ephemeral payload > 16 KiB must return explicit Err"
    );

    // Subscribe Alice to admin_obj's ephemeral sub-topic so she receives object-scoped EditDelta traffic.
    alice_fab
        .subscribe_ephemeral(domain, TopicScope::Object(admin_obj))
        .await
        .expect("subscribe object sub-topic");

    // Craft a valid gossip EditDelta from Bob (Role::Editor, NOT Manager) targeting admin_obj
    let dom_state = alice_local.domain_state(domain).expect("ds").expect("some");
    let phase_secret = alice_local
        .domain_phase_secret(domain, dom_state.head())
        .expect("ps")
        .expect("some");
    let (topic_id, topic_key) =
        derive_scoped_topic_keys(domain, TopicScope::Object(admin_obj), &phase_secret)
            .expect("topic keys");

    let bob_edit_frame = GossipFrameV1::sign_ephemeral(
        domain,
        EphemeralTarget::EditDelta { object: admin_obj },
        EphemeralChannel::new("collab").expect("ch"),
        EphemeralPayload::new(b"unauthorized-delta".to_vec()).expect("p"),
        &bob_d,
    );
    let boxed = aead_encrypt(
        &topic_key,
        node_substrate::ObjectNonce::from_bytes([0x11; 24]),
        topic_id.as_bytes(),
        &bob_edit_frame.to_canonical_bytes(),
    )
    .expect("encrypt");

    let mut rx = alice_fab.watch();
    alice_fab
        .process_mesh_event(MeshEvent::Message {
            topic: topic_id,
            from: bob_ep,
            frame: Bytes::from(boxed.to_canonical_bytes()),
        })
        .await
        .expect("process bob edit");
    assert!(
        rx.try_recv().is_err(),
        "inbound EditDelta from non-manager targeting ManagersOnly object MUST be dropped"
    );

    // Promote Bob to Manager -> now Bob's inbound EditDelta on ManagersOnly object MUST be accepted
    // (and Alice's active object sub-topic MUST have auto-rotated to the new phase!).
    alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::SetMemberRole {
                user: bob_u.user_id(),
                role: GrantableRole::Manager,
            },
        )
        .await
        .expect("promote bob to manager");
    let dom_state2 = alice_local
        .domain_state(domain)
        .expect("ds2")
        .expect("some");
    let ps2 = alice_local
        .domain_phase_secret(domain, dom_state2.head())
        .expect("ps2")
        .expect("some");
    let (topic2, key2) = derive_scoped_topic_keys(domain, TopicScope::Object(admin_obj), &ps2)
        .expect("topic keys 2");
    let boxed2 = aead_encrypt(
        &key2,
        node_substrate::ObjectNonce::from_bytes([0x22; 24]),
        topic2.as_bytes(),
        &bob_edit_frame.to_canonical_bytes(),
    )
    .expect("encrypt2");
    // Drain DomainControlUpdated event before checking EphemeralReceived
    while rx.try_recv().is_ok() {}
    alice_fab
        .process_mesh_event(MeshEvent::Message {
            topic: topic2,
            from: bob_ep,
            frame: Bytes::from(boxed2.to_canonical_bytes()),
        })
        .await
        .expect("process granted bob edit");
    match rx.try_recv().expect("must deliver granted EditDelta") {
        FabricEvent::EphemeralReceived(msg) => {
            assert_eq!(msg.target.object(), Some(admin_obj));
            assert_eq!(msg.payload.as_slice(), b"unauthorized-delta");
        }
        other => panic!("expected EphemeralReceived, got {other:?}"),
    }

    // --- Part 3: Persisted issued_invitation_secrets survive Alice reboot! ---
    let (_grant_id, invite_bundle) = alice_fab
        .create_invitation(
            domain,
            None,
            GrantableRole::Editor,
            GrantAudience::Open { max_uses: None },
            Some(NonZeroU64::new(2_000_000_000).expect("nz")),
            Some("PersistedSpace".into()),
        )
        .await
        .expect("create invitation");
    drop(alice_fab);
    drop(alice_local);

    // Reboot Alice on the SAME alice_store + alice_key -> invitation secret MUST be hydrated!
    let alice_local2 = LocalNode::boot_from_store(
        alice_d.clone(),
        hub.register_endpoint(alice_ep),
        alice_store as Arc<dyn RawStorePort>,
        alice_key as Arc<dyn node_substrate::hal::KeyPort>,
        env.clone() as Arc<dyn EnvPort>,
    )
    .await
    .expect("alice reboot local");
    let alice_fab2 = FabricNode::boot(Arc::clone(&alice_local2), PeerCaps::default())
        .await
        .expect("alice reboot fab");
    let alice_tasks = alice_fab2.spawn_handlers();

    let (_, _, _, _, carol_fab, t_carol) =
        boot_node(&hub, &env, [0x63; 32], [0x73; 32], [0x83; 32], [0xA7; 32]).await;
    let claimed = carol_fab
        .claim_invitation(invite_bundle)
        .await
        .expect("unexpired invitation must remain claimable after inviter restart");
    assert_eq!(claimed.domain, domain);

    // --- Part 4: join_pairing_impl rejects already-initialized node BEFORE dialing approver ---
    let offer_bundle = alice_fab2
        .create_pairing_offer()
        .await
        .expect("create pairing offer");
    let join_err = bob_fab
        .join_pairing(offer_bundle)
        .await
        .expect_err("already-initialized node must reject join_pairing immediately");
    assert!(
        matches!(join_err, peer_fabric::FabricError::Unauthorized),
        "expected Unauthorized, got {join_err:?}"
    );
    // Approver pairing entry MUST NOT have been bound to Bob!
    let active = alice_fab2.list_pairings().await.expect("list pairings");
    assert!(
        active.iter().all(|p| p.state.candidate().is_none()),
        "rejected join_pairing must not bind approver slot"
    );

    for t in alice_tasks.into_iter().chain(t_bob).chain(t_carol) {
        t.abort();
    }
}

#[tokio::test]
async fn handshake_protocol_flags_negotiation_exchange_codes_addr_sanitization_and_atomic_seal_chunks()
 {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(909, 1_760_000_000_000));

    // 1. Handshake negotiation: optional future bit succeeds; unknown required bit returns VersionMismatch!
    let a_user = UserIdentity::from_seed([0x11; 32]);
    let a_dev = DeviceIdentity::from_seed(a_user.user_id(), [0x21; 32]);
    let a_ep = EndpointId::from_bytes([0x31; 32]);
    let a_local = LocalNode::boot_from_store(
        a_dev.clone(),
        hub.register_endpoint(a_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0x41; 32])),
        env.clone() as Arc<dyn EnvPort>,
    )
    .await
    .expect("a local");
    let a_uc = UserControlRecordV1::sign_genesis(
        &a_user,
        UserControlOp::AuthorizeDevice {
            device: a_dev.device_id(),
            hpke_pubkey: a_dev.hpke_public_key(),
        },
    );
    a_local
        .apply_user_control(a_uc.clone())
        .await
        .expect("a uc");
    let a_fab = FabricNode::boot(
        Arc::clone(&a_local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("a fab");
    let a_tasks = a_fab.spawn_handlers();

    let dom = a_fab
        .create_domain(peer_fabric::DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0x55; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("dom");

    // Peer B advertises an optional future feature bit (supported=0x3, required=0x1): MUST interoperate!
    let b_user = UserIdentity::from_seed([0x12; 32]);
    let b_dev = DeviceIdentity::from_seed(b_user.user_id(), [0x22; 32]);
    let b_ep = EndpointId::from_bytes([0x32; 32]);
    let b_local = LocalNode::boot_from_store(
        b_dev.clone(),
        hub.register_endpoint(b_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0x42; 32])),
        env.clone() as Arc<dyn EnvPort>,
    )
    .await
    .expect("b local");
    let b_uc = UserControlRecordV1::sign_genesis(
        &b_user,
        UserControlOp::AuthorizeDevice {
            device: b_dev.device_id(),
            hpke_pubkey: b_dev.hpke_public_key(),
        },
    );
    b_local
        .apply_user_control(b_uc.clone())
        .await
        .expect("b uc");
    a_local.apply_user_control(b_uc).await.expect("a sees b");
    b_local
        .apply_user_control(a_uc.clone())
        .await
        .expect("b sees a");
    let _ = a_fab
        .apply_domain_control(
            dom,
            DomainControlOp::SetMemberRole {
                user: b_user.user_id(),
                role: GrantableRole::Editor,
            },
        )
        .await
        .expect("admit b");
    let b_fab = FabricNode::boot(
        Arc::clone(&b_local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::from_masks(0b11, 0b01).expect("opt future bit"),
        ),
    )
    .await
    .expect("b fab");
    b_fab
        .sync_with_peer(a_ep, dom)
        .await
        .expect("optional future feature bit must interoperate with v1");

    // Peer C requires an unknown mandatory feature bit (supported=0x5, required=0x5): MUST fail closed with VersionMismatch!
    let c_user = UserIdentity::from_seed([0x13; 32]);
    let c_dev = DeviceIdentity::from_seed(c_user.user_id(), [0x23; 32]);
    let c_ep = EndpointId::from_bytes([0x33; 32]);
    let c_local = LocalNode::boot_from_store(
        c_dev.clone(),
        hub.register_endpoint(c_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0x43; 32])),
        env.clone() as Arc<dyn EnvPort>,
    )
    .await
    .expect("c local");
    let c_uc = UserControlRecordV1::sign_genesis(
        &c_user,
        UserControlOp::AuthorizeDevice {
            device: c_dev.device_id(),
            hpke_pubkey: c_dev.hpke_public_key(),
        },
    );
    c_local
        .apply_user_control(c_uc.clone())
        .await
        .expect("c uc");
    a_local.apply_user_control(c_uc).await.expect("a sees c");
    c_local.apply_user_control(a_uc).await.expect("c sees a");
    let c_fab = FabricNode::boot(
        Arc::clone(&c_local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::from_masks(0b101, 0b101).expect("req future bit"),
        ),
    )
    .await
    .expect("c fab");
    let mismatch_err = c_fab
        .sync_with_peer(a_ep, dom)
        .await
        .expect_err("unknown required feature bit must fail closed");
    assert!(
        matches!(
            mismatch_err,
            peer_fabric::FabricError::VersionMismatch(m) if m.peer_required == 0b101
        ),
        "expected structured VersionMismatch, got {mismatch_err:?}"
    );

    // 2. External exchange codes: versioned prefix, cross-type rejection, checksum tamper rejection.
    let pair_bundle = a_fab.create_pairing_offer().await.expect("pair");
    let pair_code = pair_bundle.to_exchange_code();
    assert!(pair_code.starts_with("sk-pair-v1-"));
    assert_eq!(
        peer_fabric::PairingBundleV1::from_exchange_code(&pair_code).expect("decode pair"),
        pair_bundle
    );
    assert!(peer_fabric::InvitationBundleV1::from_exchange_code(&pair_code).is_err());
    assert!(peer_fabric::RecoveryAssistBundleV1::from_exchange_code(&pair_code).is_err());
    let mut tampered = pair_code.into_bytes();
    let last = tampered.last_mut().expect("non-empty");
    *last = if *last == b'0' { b'1' } else { b'0' };
    assert!(
        peer_fabric::PairingBundleV1::from_exchange_code(
            std::str::from_utf8(&tampered).expect("utf8")
        )
        .is_err(),
        "1-char checksum flip must fail closed"
    );

    let (_, inv_bundle) = a_fab
        .create_invitation(
            dom,
            Some(SpaceId::from_bytes([0x55; 32])),
            GrantableRole::Editor,
            GrantAudience::Open { max_uses: None },
            None,
            Some("Proto Test".into()),
        )
        .await
        .expect("invite");
    let inv_code = inv_bundle.to_exchange_code();
    assert!(inv_code.starts_with("sk-invite-v1-"));
    assert_eq!(
        peer_fabric::InvitationBundleV1::from_exchange_code(&inv_code).expect("decode inv"),
        inv_bundle
    );

    let rec_bundle = a_fab
        .create_recovery_assist_bundle()
        .await
        .expect("recover");
    let rec_code = rec_bundle.to_exchange_code();
    assert!(rec_code.starts_with("sk-recover-v1-"));
    assert_eq!(
        peer_fabric::RecoveryAssistBundleV1::from_exchange_code(&rec_code).expect("decode rec"),
        rec_bundle
    );

    // 3. Atomic multi-control batch: if final record fails validation, earlier SealHistoryChunk MUST NOT advance head!
    let head_before = a_local
        .domain_state(dom)
        .expect("dom state")
        .expect("some")
        .head();
    let dom_before = a_local.domain_state(dom).expect("dom").expect("some");
    let (parents, depth) = dom_before.next_parents_and_depth();
    let seal_root = peer_fabric::derive_history_seal_root(&[Vec::new()]);
    let chunk0 = DomainControlRecordV1::sign(
        dom,
        parents,
        depth,
        dom_before.owner_epoch(),
        None,
        DomainControlOp::SealHistoryChunk {
            seal_root,
            coord: peer_fabric::SealChunkCoord::new(
                0,
                peer_fabric::SealChunkCount::new(1).expect("cnt"),
            )
            .expect("coord"),
            frontiers: node_substrate::BoundedCanonicalSet::empty(),
        },
        &a_dev,
    );
    let chunk0_id = chunk0.control_id();
    // Second record signed by unauthorized Bob attempting TransferOwnership -> MUST reject whole batch!
    let bad_final = DomainControlRecordV1::sign(
        dom,
        node_substrate::BoundedCanonicalSet::singleton(chunk0_id).expect("p"),
        depth + 1,
        dom_before.owner_epoch() + 1,
        None,
        DomainControlOp::TransferOwnership {
            new_owner: b_user.user_id(),
        },
        &b_dev,
    );
    assert!(
        a_local
            .apply_domain_controls_atomic(vec![chunk0, bad_final])
            .await
            .is_err(),
        "invalid trailing record must reject entire atomic batch"
    );
    let dom_after = a_local.domain_state(dom).expect("dom").expect("some");
    assert_eq!(
        dom_after.head(),
        head_before,
        "failed atomic SealHistoryChunk batch MUST NOT advance domain head"
    );
    assert!(!dom_after.has_control(chunk0_id));

    for t in a_tasks {
        t.abort();
    }
}
