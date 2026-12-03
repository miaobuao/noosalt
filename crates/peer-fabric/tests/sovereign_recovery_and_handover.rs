//! Production Rust + MemHal security, crash-safety, and recovery tests for sovereign root
//! sealing, single-management-host 3-phase handover, auto-scrub on demotion, and peer-assisted
//! vs standalone cold recovery.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::{KvNamespace, KvWriteOp, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, Argon2idParams, CLIENT_IDENTITY_PROFILE, EncryptedRecoveryCard, EndpointId,
    KernelError, LocalNode, NodeError, OperationId, RecoveryCard, RecoveryPhrase, UserDeviceStatus,
    WireValue,
};
use peer_fabric::{
    ConnectionPreambleV1, DomainGenesisSpec, EnrolleePairingPhase, FabricCeremonies,
    FabricDataPlane, FabricNode, PeerCaps, PeerLinkReq, PeerLinkResp, ProtocolFlags,
    SPACEKERNEL_ALPN, SessionHandshakeAckV1, StorageClass, StreamOpenHeaderV1,
};

const NS_META: KvNamespace = KvNamespace::Kernel(0);
const META_KEY_SEALED_ROOT: &[u8] = b"sealed_root_v1";
const META_KEY_HANDOVER_PENDING_SEQ: &[u8] = b"handover_pending_seq_v1";

fn test_caps() -> PeerCaps {
    PeerCaps::new(
        StorageClass::Durable,
        NonZeroU32::new(256 * 1024).expect("nz"),
        ProtocolFlags::V1,
    )
}

async fn open_fabric(
    hub: &InMemoryNetHub,
    env: &Arc<DeterministicEnv>,
    ep_seed: [u8; 32],
    store: Arc<InMemoryRawStore>,
    key_port: Arc<InMemoryKey>,
) -> (
    EndpointId,
    Arc<LocalNode>,
    Arc<FabricNode>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let ep = EndpointId::from_bytes(ep_seed);
    let local = LocalNode::open_store(
        hub.register_endpoint(ep),
        store,
        key_port,
        Arc::clone(env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("open local store");
    let fab = FabricNode::boot(Arc::clone(&local), test_caps())
        .await
        .expect("boot fabric");
    let tasks = fab.spawn_handlers();
    (ep, local, fab, tasks)
}

async fn pair_secondary_device(primary: &Arc<FabricNode>, secondary: &Arc<FabricNode>) {
    let offer = primary
        .create_pairing_offer()
        .await
        .expect("create pairing offer");
    let joined = secondary.join_pairing(offer).await.expect("join pairing");
    assert_eq!(joined.phase, EnrolleePairingPhase::ApproverVerified);
    let approved = primary
        .approve_pairing(joined.ceremony)
        .await
        .expect("approve pairing");
    assert!(approved.state.is_verified());
    let done = secondary
        .enrollee_pairing_status()
        .await
        .expect("poll enrollee")
        .expect("enrollee snapshot");
    assert_eq!(done.phase, EnrolleePairingPhase::Enrolled);
}

async fn send_raw_peer_req(
    client_local: &Arc<LocalNode>,
    server_ep: EndpointId,
    req: &PeerLinkReq,
) -> PeerLinkResp {
    let alpn = node_substrate::hal::AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = client_local
        .raw_net()
        .connect(server_ep, alpn)
        .await
        .expect("connect");
    let stream0 = conn.open_bi().await.expect("open stream0");
    let (initiator, client_auth) = client_local
        .start_handshake(server_ep, test_caps().to_canonical_bytes())
        .expect("start handshake");
    stream0
        .send_frame(Bytes::from(
            ConnectionPreambleV1::Session(Box::new(client_auth)).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    let server_frame = stream0
        .recv_frame()
        .await
        .expect("recv server auth")
        .expect("server auth frame");
    let peer_fabric::PeerLinkServerHandshake::Auth(server_auth) =
        peer_fabric::PeerLinkServerHandshake::from_canonical_bytes(&server_frame)
            .expect("decode server hs")
    else {
        panic!("expected PeerLinkServerHandshake::Auth");
    };
    let (_verified, client_sig) = client_local
        .finish_initiator_handshake(initiator, &server_auth)
        .expect("finish handshake");
    stream0
        .send_frame(Bytes::from(client_sig.to_canonical_bytes()))
        .await
        .expect("send client sig");
    let ack_frame = stream0
        .recv_frame()
        .await
        .expect("recv ack")
        .expect("ack frame");
    SessionHandshakeAckV1::from_canonical_bytes(&ack_frame).expect("decode ack");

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
    let resp_bytes = rpc_stream
        .recv_frame()
        .await
        .expect("recv resp")
        .expect("resp frame");
    rpc_stream.close().await;
    stream0.close().await;
    conn.close().await;
    PeerLinkResp::from_canonical_bytes(&resp_bytes).expect("decode resp")
}

#[tokio::test]
async fn sealed_root_single_host_handover_and_auto_scrub() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4101, 1_700_000_000_000));
    let root_entropy = [0xA1u8; 32];

    let store_a = Arc::new(InMemoryRawStore::new());
    let key_a = Arc::new(InMemoryKey::from_seed([0x11; 32]));
    let (ep_a, local_a, fab_a, tasks_a) = open_fabric(
        &hub,
        &env,
        [0x01; 32],
        Arc::clone(&store_a),
        Arc::clone(&key_a),
    )
    .await;
    let dev_a = fab_a
        .initialize_identity_with_root_entropy(root_entropy, [0x21; 32])
        .await
        .expect("init primary with sealed root");

    let st_a = fab_a.status().await.expect("status a");
    assert!(st_a.has_sealed_root);
    assert_eq!(
        *fab_a
            .unseal_root_entropy()
            .await
            .expect("unseal primary")
            .expect("some root"),
        root_entropy
    );
    assert!(
        store_a
            .get(NS_META, META_KEY_SEALED_ROOT)
            .await
            .expect("get raw")
            .is_some()
    );

    // Pair secondary device B: MUST NOT receive sealed root and MUST fail closed on unseal.
    let store_b = Arc::new(InMemoryRawStore::new());
    let key_b = Arc::new(InMemoryKey::from_seed([0x12; 32]));
    let (ep_b, local_b, fab_b, tasks_b) = open_fabric(
        &hub,
        &env,
        [0x02; 32],
        Arc::clone(&store_b),
        Arc::clone(&key_b),
    )
    .await;
    pair_secondary_device(&fab_a, &fab_b).await;

    let st_b_before = fab_b.status().await.expect("status b before");
    assert!(!st_b_before.has_sealed_root);
    assert!(
        local_b.unseal_root_entropy().await.is_err(),
        "secondary non-management device must never unseal sovereign root"
    );

    // Unauthorized third-party outsider Bob MUST be rejected on handover RPCs.
    let store_bob = Arc::new(InMemoryRawStore::new());
    let key_bob = Arc::new(InMemoryKey::from_seed([0x19; 32]));
    let (_ep_bob, local_bob, fab_bob, tasks_bob) = open_fabric(
        &hub,
        &env,
        [0x09; 32],
        Arc::clone(&store_bob),
        Arc::clone(&key_bob),
    )
    .await;
    fab_bob
        .initialize_identity_with_root_entropy([0xB9; 32], [0x29; 32])
        .await
        .expect("init bob");
    // Give both Alice and Bob each other's public UserControl records so handshake succeeds.
    for uc in local_a.all_user_controls().expect("a ucs") {
        local_bob.apply_user_control(uc).await.expect("bob learn a");
    }
    for uc in local_bob.all_user_controls().expect("bob ucs") {
        local_a.apply_user_control(uc).await.expect("a learn bob");
    }
    let outsider_resp = send_raw_peer_req(
        &local_bob,
        ep_a,
        &PeerLinkReq::RequestManagementHandover {
            known_user_control_seq: 0,
        },
    )
    .await;
    assert_eq!(outsider_resp, PeerLinkResp::Unauthorized);
    let outsider_commit =
        send_raw_peer_req(&local_bob, ep_a, &PeerLinkReq::CommitManagementHandover).await;
    assert_eq!(outsider_commit, PeerLinkResp::Unauthorized);

    // Real 3-phase management handover from A -> B!
    let commit_rec = fab_b
        .request_management_handover()
        .await
        .expect("live 3-phase handover must succeed");
    assert_eq!(commit_rec.user, dev_a.user);

    // B is now sole management host with sealed root; A is demoted & scrubbed on disk!
    assert!(fab_b.status().await.expect("status b").has_sealed_root);
    assert_eq!(
        *fab_b
            .unseal_root_entropy()
            .await
            .expect("unseal b")
            .expect("b root"),
        root_entropy
    );
    assert!(
        !fab_a
            .status()
            .await
            .expect("status a after")
            .has_sealed_root
    );
    assert!(
        store_a
            .get(NS_META, META_KEY_SEALED_ROOT)
            .await
            .expect("get a raw")
            .is_none(),
        "old management host MUST atomically scrub META_KEY_SEALED_ROOT on handover commit"
    );
    assert!(
        local_a.unseal_root_entropy().await.is_err(),
        "demoted host must fail closed on unseal"
    );

    // Cold reboot both nodes and verify single-host invariant persists cleanly.
    for t in tasks_a.into_iter().chain(tasks_b).chain(tasks_bob) {
        t.abort();
    }
    let (_ep_a2, local_a2, fab_a2, tasks_a2) =
        open_fabric(&hub, &env, [0x01; 32], store_a, key_a).await;
    let (_ep_b2, local_b2, fab_b2, tasks_b2) =
        open_fabric(&hub, &env, [0x02; 32], store_b, key_b).await;
    assert!(!fab_a2.status().await.expect("a2").has_sealed_root);
    assert!(fab_b2.status().await.expect("b2").has_sealed_root);
    assert_eq!(
        *local_b2
            .unseal_root_entropy()
            .await
            .expect("b2 unseal")
            .expect("b2 root"),
        root_entropy
    );
    let _ = (ep_b, local_a2);
    for t in tasks_a2.into_iter().chain(tasks_b2) {
        t.abort();
    }
}

#[tokio::test]
async fn handover_crash_point_matrix_never_loses_root_or_allows_dual_export() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4102, 1_700_000_000_000));
    let root_entropy = [0xC2u8; 32];

    let store_a = Arc::new(InMemoryRawStore::new());
    let key_a = Arc::new(InMemoryKey::from_seed([0x31; 32]));
    let (_ep_a, local_a, fab_a, tasks_a) = open_fabric(
        &hub,
        &env,
        [0x41; 32],
        Arc::clone(&store_a),
        Arc::clone(&key_a),
    )
    .await;
    fab_a
        .initialize_identity_with_root_entropy(root_entropy, [0x51; 32])
        .await
        .expect("init a");

    let store_b = Arc::new(InMemoryRawStore::new());
    let key_b = Arc::new(InMemoryKey::from_seed([0x32; 32]));
    let (_ep_b, local_b, fab_b, tasks_b) = open_fabric(
        &hub,
        &env,
        [0x42; 32],
        Arc::clone(&store_b),
        Arc::clone(&key_b),
    )
    .await;
    pair_secondary_device(&fab_a, &fab_b).await;
    let dev_b = local_b.local_device().expect("dev b").device_id();

    // Crash Point 1: B stages handover root, crashes BEFORE A commits SetManagementHost.
    local_b
        .stage_handover_sealed_root(root_entropy)
        .await
        .expect("stage handover root");
    assert!(
        !local_b.has_sealed_root(),
        "staged root MUST NOT be exportable before SetManagementHost commits"
    );
    assert!(
        local_b.unseal_root_entropy().await.is_err(),
        "staged root MUST fail closed on export before SetManagementHost commits"
    );
    for t in tasks_b {
        t.abort();
    }

    // Reboot B while A commits SetManagementHost { B } (simulating crash between Phase 3 commit on A
    // and reply delivery to B!).
    let commit_rec = local_a
        .apply_local_user_control(node_substrate::UserControlOp::SetManagementHost {
            device: dev_b,
        })
        .await
        .expect("a commits handover");
    assert!(
        store_a
            .get(NS_META, META_KEY_SEALED_ROOT)
            .await
            .expect("a raw")
            .is_none(),
        "A scrubbed its root on commit"
    );

    // B reboots BEFORE receiving `commit_rec`! B's boot MUST preserve staged root (still unexportable).
    let (_ep_b2, local_b2, _fab_b2, tasks_b2) = open_fabric(
        &hub,
        &env,
        [0x42; 32],
        Arc::clone(&store_b),
        Arc::clone(&key_b),
    )
    .await;
    assert!(
        store_b
            .get(NS_META, META_KEY_SEALED_ROOT)
            .await
            .expect("b raw")
            .is_some(),
        "rebooting before receiving SetManagementHost MUST preserve staged root"
    );
    assert!(
        !local_b2.has_sealed_root(),
        "must remain locked out from export until SetManagementHost arrives"
    );

    // Now B receives `commit_rec` via normal sync -> root is promoted & pending marker cleared!
    local_b2
        .apply_user_control(commit_rec)
        .await
        .expect("apply commit_rec");
    assert!(local_b2.has_sealed_root());
    assert!(
        store_b
            .get(NS_META, META_KEY_HANDOVER_PENDING_SEQ)
            .await
            .expect("pending cleared")
            .is_none()
    );
    assert_eq!(
        *local_b2
            .unseal_root_entropy()
            .await
            .expect("unseal after sync")
            .expect("root present"),
        root_entropy
    );

    for t in tasks_a.into_iter().chain(tasks_b2) {
        t.abort();
    }
}

#[tokio::test]
async fn cold_recovery_peer_assisted_and_standalone_plus_old_host_demotion_scrub() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4103, 1_700_000_000_000));
    let root_entropy = [0xD3u8; 32];
    let expected_user = RecoveryPhrase::from_entropy(root_entropy)
        .expect("phrase")
        .user_id();

    let store_a = Arc::new(InMemoryRawStore::new());
    let key_a = Arc::new(InMemoryKey::from_seed([0x61; 32]));
    let (_ep_a, local_a, fab_a, tasks_a) = open_fabric(
        &hub,
        &env,
        [0x71; 32],
        Arc::clone(&store_a),
        Arc::clone(&key_a),
    )
    .await;
    fab_a
        .initialize_identity_with_root_entropy(root_entropy, [0x81; 32])
        .await
        .expect("init a");
    let dom = AccessDomainId::from_bytes([0x99; 32]);
    fab_a
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create domain");

    // Export BOTH short-password encrypted card AND explicit unencrypted plaintext card.
    let card = RecoveryCard::generate_with_display_name(
        OperationId::from_bytes([0xEE; 32]),
        CLIENT_IDENTITY_PROFILE,
        *fab_a
            .unseal_root_entropy()
            .await
            .expect("unseal")
            .expect("root"),
        Some("Alice"),
    )
    .expect("generate card");
    let short_encrypted = EncryptedRecoveryCard::seal_with_params(
        &card,
        "abc",
        Some("3-char test"),
        Argon2idParams::new(
            Argon2idParams::MIN_M_KIB,
            Argon2idParams::MIN_T_COST,
            Argon2idParams::MIN_P_COST,
        )
        .expect("min argon2 params"),
        [0x11; 16],
        [0x22; 24],
    )
    .expect("seal short password");
    let plaintext_card =
        EncryptedRecoveryCard::seal_unencrypted(&card, Some("paper")).expect("seal plaintext");
    assert!(short_encrypted.is_encrypted());
    assert!(!plaintext_card.is_encrypted());
    assert_eq!(
        *EncryptedRecoveryCard::from_bytes_or_armor(short_encrypted.to_armor().as_bytes())
            .expect("parse enc")
            .open("abc")
            .expect("open short")
            .root_entropy()
            .expect("entropy"),
        root_entropy
    );
    assert_eq!(
        *EncryptedRecoveryCard::from_bytes_or_armor(plaintext_card.to_armor().as_bytes())
            .expect("parse plain")
            .open("")
            .expect("open plain")
            .root_entropy()
            .expect("entropy"),
        root_entropy
    );

    // Pair secondary device B, then use B (non-management!) to assist cold recovery of C.
    let store_b = Arc::new(InMemoryRawStore::new());
    let key_b = Arc::new(InMemoryKey::from_seed([0x62; 32]));
    let (_ep_b, local_b, fab_b, tasks_b) = open_fabric(
        &hub,
        &env,
        [0x72; 32],
        Arc::clone(&store_b),
        Arc::clone(&key_b),
    )
    .await;
    pair_secondary_device(&fab_a, &fab_b).await;

    let assist = fab_b
        .create_recovery_assist_bundle()
        .await
        .expect("assist bundle from non-management peer");
    let store_c = Arc::new(InMemoryRawStore::new());
    let key_c = Arc::new(InMemoryKey::from_seed([0x63; 32]));
    let (_ep_c, local_c, fab_c, tasks_c) = open_fabric(
        &hub,
        &env,
        [0x73; 32],
        Arc::clone(&store_c),
        Arc::clone(&key_c),
    )
    .await;
    let dev_c = fab_c
        .recover_identity_from_peer_with_root(root_entropy, assist)
        .await
        .expect("peer-assisted cold recovery");
    assert_eq!(dev_c.user, expected_user);
    assert!(
        fab_c.status().await.expect("c status").has_sealed_root,
        "recovered host MUST seal sovereign root"
    );
    assert_eq!(
        *local_c
            .unseal_root_entropy()
            .await
            .expect("c unseal")
            .expect("c root"),
        root_entropy
    );

    // When old host A receives the recovered user control chain, A MUST auto-scrub its sealed root!
    let recovered_ucs = local_c.user_control_records(expected_user).expect("c ucs");
    local_a
        .apply_user_controls_batch(recovered_ucs)
        .await
        .expect("a syncs recovered chain");
    assert!(
        !local_a.has_sealed_root(),
        "demoted old host A must lose sealed root flag"
    );
    assert!(
        store_a
            .get(NS_META, META_KEY_SEALED_ROOT)
            .await
            .expect("a raw")
            .is_none(),
        "demoted old host A must scrub META_KEY_SEALED_ROOT from disk"
    );

    // Retire old device A from C and verify A cannot request handover or unseal.
    fab_c
        .retire_device(local_a.local_device().expect("a dev").device_id())
        .await
        .expect("retire A");
    let c_devices = fab_c.list_devices().await.expect("list devices");
    assert!(
        c_devices
            .iter()
            .any(|d| d.device == dev_c.device && d.status == UserDeviceStatus::ManagementHost)
    );
    assert!(c_devices.iter().any(|d| {
        d.device == local_a.local_device().expect("a dev").device_id()
            && d.status == UserDeviceStatus::Retired
    }));
    // Verify retired requester is rejected directly by `unseal_root_entropy_for_handover`.
    assert!(matches!(
        local_c
            .unseal_root_entropy_for_handover(local_a.local_device().expect("a dev").device_id())
            .await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // Standalone disaster cold recovery on fresh device D without ANY live peer!
    let store_d = Arc::new(InMemoryRawStore::new());
    let key_d = Arc::new(InMemoryKey::from_seed([0x64; 32]));
    let (_ep_d, local_d, fab_d, tasks_d) = open_fabric(
        &hub,
        &env,
        [0x74; 32],
        Arc::clone(&store_d),
        Arc::clone(&key_d),
    )
    .await;
    let dev_d = fab_d
        .recover_identity_standalone(root_entropy)
        .await
        .expect("standalone cold recovery");
    assert_eq!(dev_d.user, expected_user);
    assert!(fab_d.status().await.expect("d status").has_sealed_root);
    assert_eq!(
        *local_d
            .unseal_root_entropy()
            .await
            .expect("d unseal")
            .expect("d root"),
        root_entropy
    );

    let _ = local_b;
    for t in tasks_a
        .into_iter()
        .chain(tasks_b)
        .chain(tasks_c)
        .chain(tasks_d)
    {
        t.abort();
    }
}

#[tokio::test]
async fn sealed_root_tamper_and_cross_store_transplant_fail_closed() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4104, 1_700_000_000_000));
    let root_entropy = [0xE4u8; 32];

    let store_1 = Arc::new(InMemoryRawStore::new());
    let shared_key = Arc::new(InMemoryKey::from_seed([0x77; 32]));
    let (_ep_1, local_1, fab_1, tasks_1) = open_fabric(
        &hub,
        &env,
        [0x81; 32],
        Arc::clone(&store_1),
        Arc::clone(&shared_key),
    )
    .await;
    fab_1
        .initialize_identity_with_root_entropy(root_entropy, [0x91; 32])
        .await
        .expect("init 1");

    let raw_sealed_1 = store_1
        .get(NS_META, META_KEY_SEALED_ROOT)
        .await
        .expect("read raw 1")
        .expect("sealed root 1");

    // 1. Cross-store transplant (same master key, same user, DIFFERENT store_id) MUST fail closed!
    let store_2 = Arc::new(InMemoryRawStore::new());
    let (_ep_2, local_2, fab_2, tasks_2) = open_fabric(
        &hub,
        &env,
        [0x82; 32],
        Arc::clone(&store_2),
        Arc::clone(&shared_key),
    )
    .await;
    fab_2
        .initialize_identity_with_root_entropy(root_entropy, [0x92; 32])
        .await
        .expect("init 2");
    store_2
        .commit_batch(vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_SEALED_ROOT.to_vec(),
            value: raw_sealed_1.clone(),
        }])
        .await
        .expect("transplant raw row");
    assert!(
        local_2.unseal_root_entropy().await.is_err(),
        "transplanted sealed_root_v1 from another store_id MUST fail AEAD verification"
    );

    // 2. Single-bit flip in store_1's own sealed_root_v1 MUST fail closed!
    let mut tampered = raw_sealed_1.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    store_1
        .commit_batch(vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_SEALED_ROOT.to_vec(),
            value: Bytes::from(tampered),
        }])
        .await
        .expect("tamper row");
    assert!(
        local_1.unseal_root_entropy().await.is_err(),
        "bit-flipped sealed_root_v1 MUST fail AEAD verification"
    );

    for t in tasks_1.into_iter().chain(tasks_2) {
        t.abort();
    }
}
