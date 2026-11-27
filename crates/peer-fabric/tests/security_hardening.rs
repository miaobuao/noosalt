//! Security regression tests for ceremony and transport hardening:
//! - `RECOVERY_ALPN` requires armed single-use `assist_secret` + matching local user + active membership scope.
//! - `INVITATION_ALPN` requires verified `claimer_sig` and enforces `include_history = false`.
//! - `FetchChunks` blocks cross-domain blob chunk oracle.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::{AlpnId, KeyRange, KvNamespace, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy,
    BoundedCanonicalSet, CanonicalSet, CeremonySecret, DagPolicy, DeviceIdentity, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainTopology, DomainVisibility, EndpointId,
    GrantAudience, GrantableRole, HistorySealV1, INVITATION_ALPN, InlinePayload, InvitationWireReq,
    InvitationWireResp, KernelError, LocalNode, MAX_INLINE_SEAL_RECORDS, NodeError, ObjectFlags,
    ObjectGenesisV1, ObjectNonce, PAIRING_ALPN, PairingWireReq, PairingWireResp, PhaseSecret,
    RECOVERY_ALPN, RecordContextV1, RecordPayloadV1, RecordPlaintextV1, RecoveryWireReq,
    RecoveryWireResp, RetentionRef, SignedRecordV1, SpaceId, StorageEpoch, SubkeyClaimV1,
    TakeoverProof, TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WireValue,
    WriteGrantId, WriteGrantSpec, WritePolicy,
};
use peer_fabric::{
    AppendRecordRequest, AreaOfInterest, DomainGenesisSpec, EphemeralChannel, EphemeralPayload,
    EphemeralPublishRequest, EphemeralTarget, FabricEvent, FabricFacade, FabricNode, GossipFrameV1,
    ObjectScope, PeerCaps, ProtocolFlags, StorageClass,
};

async fn boot_uninitialized_node(
    hub: &InMemoryNetHub,
    env: &Arc<DeterministicEnv>,
    ep_seed: [u8; 32],
    key_seed: [u8; 32],
) -> (
    EndpointId,
    Arc<InMemoryRawStore>,
    Arc<LocalNode>,
    Arc<FabricNode>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    let ep = EndpointId::from_bytes(ep_seed);
    let store = Arc::new(InMemoryRawStore::new());
    let local = LocalNode::open_store(
        hub.register_endpoint(ep),
        Arc::clone(&store) as Arc<dyn RawStorePort>,
        Arc::new(InMemoryKey::from_seed(key_seed)),
        Arc::clone(env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("open uninitialized store");
    let fab = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot uninitialized fabric");
    let tasks = fab.spawn_handlers();
    (ep, store, local, fab, tasks)
}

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
    .expect("boot local node");
    let uc = UserControlRecordV1::sign(
        &user,
        0,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth self dev");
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
    (user, dev, ep, local, fab, tasks)
}

#[tokio::test]
async fn recovery_alpn_rejects_unsolicited_cross_user_and_replay_requests() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(1001, 1_700_000_000_000));

    let (alice_user, _alice_dev, alice_ep, _alice_local, alice_fab, alice_tasks) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_user, _bob_dev, _bob_ep, bob_local, bob_fab, bob_tasks) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (_new_ep, _new_store, _new_local, new_fab, new_tasks) =
        boot_uninitialized_node(&hub, &env, [103; 32], [203; 32]).await;

    let domain = AccessDomainId::from_bytes([0x44; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("alice domain");

    // 1. Unsolicited Start with random secret MUST be rejected fail-closed.
    let stream = bob_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(RECOVERY_ALPN).expect("alpn"),
        )
        .await
        .expect("open recovery stream");
    let unsolicited = RecoveryWireReq::Start {
        user: alice_user.user_id(),
        assist_secret: CeremonySecret::from_bytes([0x99; 32]),
    };
    stream
        .send_frame(Bytes::from(unsolicited.to_canonical_bytes()))
        .await
        .expect("send start");
    let resp_bytes = stream.recv_frame().await.expect("recv").expect("frame");
    let resp = RecoveryWireResp::from_canonical_bytes(&resp_bytes).expect("decode resp");
    assert!(matches!(resp, RecoveryWireResp::Rejected { .. }));
    stream.close().await;

    // 2. Arm a single-use recovery assist bundle on Alice.
    let assist = alice_fab
        .create_recovery_assist_bundle()
        .await
        .expect("create assist bundle");

    // 2a. Cross-user Start using Bob's UserId MUST be rejected even with the armed secret.
    let stream2 = bob_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(RECOVERY_ALPN).expect("alpn"),
        )
        .await
        .expect("open recovery stream 2");
    let wrong_user = RecoveryWireReq::Start {
        user: bob_user.user_id(),
        assist_secret: assist.assist_secret.clone(),
    };
    stream2
        .send_frame(Bytes::from(wrong_user.to_canonical_bytes()))
        .await
        .expect("send wrong user");
    let resp2_bytes = stream2.recv_frame().await.expect("recv2").expect("frame2");
    let resp2 = RecoveryWireResp::from_canonical_bytes(&resp2_bytes).expect("decode resp2");
    assert!(matches!(resp2, RecoveryWireResp::Rejected { .. }));
    stream2.close().await;

    // 2b-pre. F-05: Already-initialized node MUST refuse adopt_device_identity / recovery!
    let overwrite_res = bob_fab
        .recover_identity_from_peer(alice_user.clone(), assist.clone())
        .await;
    assert!(
        overwrite_res.is_err(),
        "already-initialized node must refuse identity overwrite"
    );

    // 2b. Legitimate recovery on a fresh uninitialized node succeeds once.
    let assist2 = alice_fab
        .create_recovery_assist_bundle()
        .await
        .expect("create second assist bundle");
    new_fab
        .recover_identity_from_peer(alice_user.clone(), assist2.clone())
        .await
        .expect("legitimate recovery succeeds");

    // 2c. Replaying the same single-use assist bundle MUST fail closed.
    let (_r_e, _r_s, _r_l, replay_fab, replay_tasks) =
        boot_uninitialized_node(&hub, &env, [104; 32], [204; 32]).await;
    let replay_res = replay_fab
        .recover_identity_from_peer(alice_user, assist2)
        .await;
    assert!(replay_res.is_err(), "replayed assist bundle must fail");

    for t in alice_tasks
        .into_iter()
        .chain(bob_tasks)
        .chain(new_tasks)
        .chain(replay_tasks)
    {
        t.abort();
    }
}

#[tokio::test]
async fn invitation_alpn_rejects_forged_claimer_sig_and_accepts_valid_signed_claim() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(1002, 1_700_000_000_000));

    let (_alice_user, _alice_dev, alice_ep, _alice_local, alice_fab, alice_tasks) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_user, bob_dev, bob_ep, bob_local, _bob_fab, bob_tasks) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (mallory_user, mallory_dev, _mallory_ep, mallory_local, _mallory_fab, mallory_tasks) =
        boot_node(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    let domain = AccessDomainId::from_bytes([0x55; 32]);
    let space = SpaceId::from_bytes([0x55; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("alice domain");

    let (_grant_id, bundle) = alice_fab
        .create_invitation(
            domain,
            Some(space),
            GrantableRole::Editor,
            GrantAudience::Targeted(bob_user.user_id()),
            Some(NonZeroU64::new(2_000_000_000).expect("nz")),
            Some("Test Space".into()),
        )
        .await
        .expect("create invitation");
    let invitation = bundle.invitation;

    // 1. Mallory attempts to impersonate Bob using Bob's user controls + device_ref, but signing
    //    with Mallory's key -> MUST be rejected fail-closed!
    let forged_sig = InvitationWireReq::sign_claim(&mallory_dev, &invitation, bob_ep);
    let forged_req = InvitationWireReq {
        invitation: invitation.clone(),
        claimer_user_controls: bob_local
            .user_control_records(bob_user.user_id())
            .expect("uc"),
        claimer_device: bob_dev.device_ref(),
        claimer_endpoint: bob_ep,
        claimer_sig: forged_sig,
    };
    let s1 = mallory_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(INVITATION_ALPN).expect("alpn"),
        )
        .await
        .expect("open forged invite stream");
    s1.send_frame(Bytes::from(forged_req.to_canonical_bytes()))
        .await
        .expect("send forged");
    let r1_bytes = s1.recv_frame().await.expect("r1").expect("r1 frame");
    let r1 = InvitationWireResp::from_canonical_bytes(&r1_bytes).expect("decode r1");
    assert!(
        matches!(r1, InvitationWireResp::Rejected { .. }),
        "forged claimer_sig must be rejected (mallory={:?})",
        mallory_user.user_id()
    );
    s1.close().await;

    // 2. Bob sends a properly signed claim -> MUST be admitted cleanly.
    let valid_sig = InvitationWireReq::sign_claim(&bob_dev, &invitation, bob_ep);
    let valid_req = InvitationWireReq {
        invitation,
        claimer_user_controls: bob_local
            .user_control_records(bob_user.user_id())
            .expect("uc"),
        claimer_device: bob_dev.device_ref(),
        claimer_endpoint: bob_ep,
        claimer_sig: valid_sig,
    };
    let s2 = bob_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(INVITATION_ALPN).expect("alpn"),
        )
        .await
        .expect("open valid invite stream");
    s2.send_frame(Bytes::from(valid_req.to_canonical_bytes()))
        .await
        .expect("send valid");
    let r2_bytes = s2.recv_frame().await.expect("r2").expect("r2 frame");
    let r2 = InvitationWireResp::from_canonical_bytes(&r2_bytes).expect("decode r2");
    assert!(
        matches!(r2, InvitationWireResp::Admitted { .. }),
        "expected Admitted, got {r2:?}"
    );
    s2.close().await;

    for t in alice_tasks
        .into_iter()
        .chain(bob_tasks)
        .chain(mallory_tasks)
    {
        t.abort();
    }
}

#[tokio::test]
async fn local_node_lock_blocks_reads_without_wiping_master_key_and_unlock_restores_state() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_700_000_000_000));
    let store = Arc::new(InMemoryRawStore::new());
    let key = Arc::new(InMemoryKey::from_seed([7u8; 32]));
    let user = UserIdentity::from_seed([1u8; 32]);
    let ep = EndpointId::from_bytes([3u8; 32]);

    let node = LocalNode::open_store(hub.register_endpoint(ep), store, key, env)
        .await
        .expect("open store");
    let device = node
        .initialize_identity(&user, [2u8; 32])
        .await
        .expect("initialize identity");

    let domain = AccessDomainId::from_bytes([9u8; 32]);
    let genesis = DomainControlRecordV1::sign(
        domain,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain,
                visibility: DomainVisibility::PrivateEncrypted,
                topology: DomainTopology::Root,
                founder: user.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        &device,
    );
    let phase = PhaseSecret::from_bytes([0x55; 32]);
    let head = node
        .apply_domain_control(genesis)
        .await
        .expect("create domain");
    node.register_phase_secret(domain, head, phase.clone())
        .await
        .expect("register phase secret");

    let payload =
        RecordPayloadV1::Inline(InlinePayload::new(b"classified-record".to_vec()).expect("p"));
    let content_root = payload.content_root();
    let obj_genesis = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("type"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(4).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: user.user_id(),
        creation_nonce: [4u8; 32],
        initial_content_root: Some(content_root),
    };
    let obj_id = obj_genesis.derive_object_id(domain);
    let signed = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: device.device_ref(),
            policy_phase: head,
            parents: BoundedCanonicalSet::default(),
            write_grant: None,
        },
        &RecordPlaintextV1::genesis(
            StorageEpoch::from_unix_ms(1_700_000_000_000),
            obj_genesis,
            Some(payload),
            BoundedCanonicalSet::default(),
        )
        .expect("pt"),
        &phase,
        ObjectNonce::from_bytes([6u8; 24]),
        &device,
    )
    .expect("seal record");
    let rec_id = signed.record_id();
    let outcome = node
        .admit_record_with_fabric_ops(signed, AdmissionOrigin::Local, Vec::new())
        .await
        .expect("admit record");
    assert!(matches!(outcome, AcceptOutcome::Admitted { .. }));
    node.put_sealed_local_kv(b"secret_key", b"sealed-value")
        .await
        .expect("put sealed kv");

    node.lock().await.expect("lock node");
    assert!(matches!(node.local_device(), Err(NodeError::Locked)));
    assert!(matches!(
        node.get_record(domain, rec_id),
        Err(NodeError::Locked)
    ));
    assert!(matches!(
        node.domain_all_phase_secrets(domain),
        Err(NodeError::Locked)
    ));
    assert!(matches!(
        node.get_sealed_local_kv(b"secret_key").await,
        Err(NodeError::Locked)
    ));
    assert!(matches!(
        node.delete_sealed_local_kv(b"secret_key").await,
        Err(NodeError::Locked)
    ));
    assert!(matches!(
        node.object_records(domain, obj_id),
        Err(NodeError::Locked)
    ));

    node.unlock().await.expect("unlock node");
    assert_eq!(
        node.local_device()
            .expect("device after unlock")
            .device_id(),
        device.device_id()
    );
    assert_eq!(
        node.get_sealed_local_kv(b"secret_key")
            .await
            .expect("sealed kv after unlock")
            .as_deref(),
        Some(b"sealed-value".as_slice())
    );
    assert!(
        node.domain_phase_secret(domain, head)
            .expect("phase secret after unlock")
            .is_some()
    );
    let rec = node
        .get_record(domain, rec_id)
        .expect("get record after unlock")
        .expect("record present");
    assert_eq!(rec.0.record_id(), rec_id);
}

#[tokio::test]
async fn fetch_chunks_blocks_cross_domain_chunk_oracle() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(1003, 1_700_000_000_000));

    let (alice_user, _alice_dev, alice_ep, alice_local, alice_fab, alice_tasks) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_user, _bob_dev, _bob_ep, bob_local, bob_fab, bob_tasks) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;

    // Share user controls so PeerLink handshake authenticates both sides.
    for uc in alice_local
        .user_control_records(alice_user.user_id())
        .expect("a uc")
    {
        bob_local.apply_user_control(uc).await.expect("apply a");
    }
    for uc in bob_local
        .user_control_records(bob_user.user_id())
        .expect("b uc")
    {
        alice_local.apply_user_control(uc).await.expect("apply b");
    }

    // Domain A is shared between Alice and Bob; Domain B is Alice-only private.
    let domain_a = AccessDomainId::from_bytes([0xaa; 32]);
    let domain_b = AccessDomainId::from_bytes([0xbb; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: domain_a,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::from([(bob_user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("domain A");
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: domain_b,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("domain B");

    // Replicate domain A control records + phase secret to Bob.
    for dc in alice_local
        .domain_control_records(domain_a)
        .expect("a controls")
    {
        bob_local.apply_domain_control(dc).await.expect("bob dc a");
    }
    for (cid, secret) in alice_local
        .domain_all_phase_secrets(domain_a)
        .expect("a secrets")
    {
        bob_local
            .register_phase_secret(domain_a, cid, secret)
            .await
            .expect("bob secret a");
    }

    // Write external blobs in Domain A and Domain B.
    let write_external =
        |local: &Arc<LocalNode>, fab: &Arc<FabricNode>, domain: AccessDomainId, data: Vec<u8>| {
            let local = Arc::clone(local);
            let fab = Arc::clone(fab);
            let founder = alice_user.user_id();
            async move {
                let sid = local
                    .begin_blob_write(domain, BlobCompressionPolicy::default())
                    .expect("begin blob");
                local
                    .write_blob_chunk(sid, &data)
                    .await
                    .expect("write chunk");
                let (blob_ref, _lease) = local.commit_blob_write(sid).await.expect("commit blob");
                let payload = RecordPayloadV1::External(blob_ref.clone());
                let spec = ObjectGenesisV1 {
                    type_id: TypeId::new("core.file@1").expect("type"),
                    write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    dag_policy: DagPolicy::mergeable(4).expect("cap"),
                    flags: ObjectFlags::NONE,
                    creator_user: founder,
                    creation_nonce: *domain.as_bytes(),
                    initial_content_root: Some(payload.content_root()),
                };
                let _ = fab
                    .create_object(
                        domain,
                        spec,
                        Some(payload),
                        BoundedCanonicalSet::try_new(vec![RetentionRef::Blob(blob_ref.clone())])
                            .expect("refs"),
                    )
                    .await
                    .expect("create external obj");
                blob_ref.chunks()[0].chunk_id()
            }
        };

    let chunk_a = write_external(&alice_local, &alice_fab, domain_a, vec![0x11; 64 * 1024]).await;
    let chunk_b = write_external(&alice_local, &alice_fab, domain_b, vec![0x22; 64 * 1024]).await;

    // Bob queries Alice's FetchChunks over Domain A asking for BOTH chunk_a and Alice-only chunk_b.
    bob_fab
        .fetch_chunks_from_peer(alice_ep, domain_a, vec![chunk_a, chunk_b])
        .await
        .expect("fetch chunks");

    assert!(
        bob_local
            .get_raw_blob_chunk(chunk_a)
            .await
            .expect("check a")
            .is_some(),
        "authorized domain_a chunk must be served"
    );
    assert!(
        bob_local
            .get_raw_blob_chunk(chunk_b)
            .await
            .expect("check b")
            .is_none(),
        "cross-domain chunk_b from Alice-only domain_b MUST NOT be served under domain_a"
    );

    for t in alice_tasks.into_iter().chain(bob_tasks) {
        t.abort();
    }
}

// ==================== Production-Path Exploit Regression Tests ====================

#[tokio::test]
async fn s1_phase_secrets_sealed_at_rest_and_reject_wrong_master_key() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2001, 1_700_000_000_000));
    let store = Arc::new(InMemoryRawStore::new());
    let right_key = Arc::new(InMemoryKey::from_seed([0x31; 32]));
    let wrong_key = Arc::new(InMemoryKey::from_seed([0x99; 32]));
    let user = UserIdentity::from_seed([0x11; 32]);
    let ep = EndpointId::from_bytes([0x21; 32]);

    let node = LocalNode::open_store(
        hub.register_endpoint(ep),
        Arc::clone(&store) as Arc<dyn RawStorePort>,
        Arc::clone(&right_key) as Arc<dyn node_substrate::KeyPort>,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("open store");
    let dev = node
        .initialize_identity(&user, [0x12; 32])
        .await
        .expect("init");
    let domain = AccessDomainId::from_bytes([0x71; 32]);
    let genesis = DomainControlRecordV1::sign(
        domain,
        None,
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain,
                visibility: DomainVisibility::PrivateEncrypted,
                topology: DomainTopology::Root,
                founder: user.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        &dev,
    );
    let head = node.apply_domain_control(genesis).await.expect("genesis");
    let secret_bytes = [0xA5; 32];
    node.register_phase_secret(domain, head, PhaseSecret::from_bytes(secret_bytes))
        .await
        .expect("register secret");

    // Raw WAL scan MUST NOT contain the 32-byte plaintext PhaseSecret anywhere!
    let page = store
        .scan_range(
            KvNamespace::Kernel(0),
            KeyRange::default(),
            None,
            NonZeroU32::new(1024).expect("nz"),
        )
        .await
        .expect("scan kernel log");
    assert!(!page.entries().is_empty());
    for (_, val) in page.entries() {
        assert!(
            !val.windows(secret_bytes.len()).any(|w| w == secret_bytes),
            "plaintext PhaseSecret MUST NOT appear in raw KV store"
        );
    }

    // Reopening the same store with the WRONG KeyPort master key MUST fail AEAD decryption!
    let bad_boot = LocalNode::open_store(
        hub.register_endpoint(EndpointId::from_bytes([0x22; 32])),
        Arc::clone(&store) as Arc<dyn RawStorePort>,
        wrong_key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await;
    assert!(
        bad_boot.is_err(),
        "reopening store with wrong master key must fail closed"
    );

    // Reopening with the RIGHT KeyPort master key MUST unseal PhaseSecret cleanly!
    let good_boot = LocalNode::open_store(
        hub.register_endpoint(EndpointId::from_bytes([0x23; 32])),
        Arc::clone(&store) as Arc<dyn RawStorePort>,
        right_key,
        env,
    )
    .await
    .expect("reopen with right key");
    let recovered = good_boot
        .domain_phase_secret(domain, head)
        .expect("query secret")
        .expect("secret recovered");
    assert_eq!(*recovered.expose_secret(), secret_bytes);
}

#[tokio::test]
async fn s2_all_prior_unsealed_phases_sealed_on_downgrade_and_removal() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2002, 1_700_000_000_000));

    let (alice_user, _alice_dev, _alice_ep, alice_local, alice_fab, alice_tasks) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_user, bob_dev, _bob_ep, bob_local, _bob_fab, bob_tasks) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (carol_user, carol_dev, _carol_ep, carol_local, _carol_fab, carol_tasks) =
        boot_node(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    for uc in bob_local
        .user_control_records(bob_user.user_id())
        .expect("b uc")
        .into_iter()
        .chain(
            carol_local
                .user_control_records(carol_user.user_id())
                .expect("c uc"),
        )
    {
        alice_local.apply_user_control(uc).await.expect("apply uc");
    }

    let domain = AccessDomainId::from_bytes([0x72; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob_user.user_id(), GrantableRole::Manager),
                (carol_user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create domain");
    let c0 = alice_local
        .domain_state(domain)
        .expect("d")
        .expect("d")
        .head();
    let c0_secret = alice_local
        .domain_phase_secret(domain, c0)
        .expect("s")
        .expect("s");

    // Advance two non-revoking metadata phases C1 and C2 without sealing C0.
    let c1 = alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::SetDomainMeta {
                label: Some("v1".into()),
                app_tag: None,
            },
        )
        .await
        .expect("c1");
    let _c2 = alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::SetDomainMeta {
                label: Some("v2".into()),
                app_tag: None,
            },
        )
        .await
        .expect("c2");

    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(4).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: alice_user.user_id(),
        creation_nonce: [7; 32],
        initial_content_root: None,
    };
    let (obj_id, gen_rid) = alice_fab
        .create_object(domain, spec, None, BoundedCanonicalSet::default())
        .await
        .expect("create obj");

    // Downgrade Bob (Manager -> Viewer) via SetMemberRole! Must seal ALL prior unsealed phases (C0, C1, C2).
    alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::SetMemberRole {
                user: bob_user.user_id(),
                role: GrantableRole::Viewer,
            },
        )
        .await
        .expect("downgrade bob");

    // Bob attempts to forge a record back-dated to unsealed-looking old phase C0 -> MUST be ClosedPhase!
    let payload_bob =
        RecordPayloadV1::Inline(InlinePayload::new(b"bob-backdated-write".to_vec()).expect("p"));
    let bob_forged = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: bob_dev.device_ref(),
            policy_phase: c0,
            parents: BoundedCanonicalSet::singleton(gen_rid).expect("s"),
            write_grant: None,
        },
        &RecordPlaintextV1::append(
            StorageEpoch::from_unix_ms(1_700_000_001_000),
            None,
            payload_bob,
            BoundedCanonicalSet::default(),
        )
        .expect("pt"),
        &c0_secret,
        ObjectNonce::from_bytes([1; 24]),
        &bob_dev,
    )
    .expect("seal bob forged");
    let res_bob = alice_local
        .admit_record_with_fabric_ops(bob_forged, AdmissionOrigin::Remote, Vec::new())
        .await
        .expect("admit check");
    assert_eq!(
        res_bob,
        AcceptOutcome::DeterministicallyRejected(KernelError::ClosedPhase),
        "downgraded Manager targeting old phase C0 must hit ClosedPhase"
    );

    // Also remove Carol -> Carol backdating to C1 MUST hit ClosedPhase!
    alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::RemoveMember {
                user: carol_user.user_id(),
            },
        )
        .await
        .expect("remove carol");
    let c1_secret = alice_local
        .domain_phase_secret(domain, c1)
        .expect("s1")
        .expect("s1");
    let payload_carol =
        RecordPayloadV1::Inline(InlinePayload::new(b"carol-backdated-write".to_vec()).expect("p"));
    let carol_forged = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: obj_id,
            author: carol_dev.device_ref(),
            policy_phase: c1,
            parents: BoundedCanonicalSet::singleton(gen_rid).expect("s"),
            write_grant: None,
        },
        &RecordPlaintextV1::append(
            StorageEpoch::from_unix_ms(1_700_000_002_000),
            None,
            payload_carol,
            BoundedCanonicalSet::default(),
        )
        .expect("pt"),
        &c1_secret,
        ObjectNonce::from_bytes([2; 24]),
        &carol_dev,
    )
    .expect("seal carol forged");
    let res_carol = alice_local
        .admit_record_with_fabric_ops(carol_forged, AdmissionOrigin::Remote, Vec::new())
        .await
        .expect("admit carol");
    assert_eq!(
        res_carol,
        AcceptOutcome::DeterministicallyRejected(KernelError::ClosedPhase),
        "removed Editor targeting old phase C1 must hit ClosedPhase"
    );

    for t in alice_tasks.into_iter().chain(bob_tasks).chain(carol_tasks) {
        t.abort();
    }
}

#[tokio::test]
async fn s3_production_rotation_and_hpke_sync_distribution_on_child_strip_and_device_retire() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2003, 1_700_000_000_000));

    let (alice_user, _alice_dev, alice_ep, alice_local, alice_fab, alice_tasks) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_user, _bob_dev, _bob_ep, bob_local, bob_fab, bob_tasks) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (carol_user, _carol_dev, _carol_ep, carol_local, carol_fab, carol_tasks) =
        boot_node(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    // Exchange user controls for PeerLink handshakes.
    let all_ucs: Vec<_> = alice_local
        .user_control_records(alice_user.user_id())
        .expect("a")
        .into_iter()
        .chain(
            bob_local
                .user_control_records(bob_user.user_id())
                .expect("b"),
        )
        .chain(
            carol_local
                .user_control_records(carol_user.user_id())
                .expect("c"),
        )
        .collect();
    for uc in &all_ucs {
        let _ = alice_local.apply_user_control(uc.clone()).await;
        let _ = bob_local.apply_user_control(uc.clone()).await;
        let _ = carol_local.apply_user_control(uc.clone()).await;
    }

    let parent_dom = AccessDomainId::from_bytes([0x81; 32]);
    let child_dom = AccessDomainId::from_bytes([0x82; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: parent_dom,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob_user.user_id(), GrantableRole::Editor),
                (carol_user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("parent");
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: child_dom,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: Some(parent_dom),
            initial_members: BTreeMap::from([
                (bob_user.user_id(), GrantableRole::Editor),
                (carol_user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("child");

    // Production Sync bootstrap (ZERO manual register_phase_secret!).
    bob_fab
        .sync_with_peer(alice_ep, parent_dom)
        .await
        .expect("bob sync parent");
    bob_fab
        .sync_with_peer(alice_ep, child_dom)
        .await
        .expect("bob sync child");
    carol_fab
        .sync_with_peer(alice_ep, parent_dom)
        .await
        .expect("carol sync parent");
    carol_fab
        .sync_with_peer(alice_ep, child_dom)
        .await
        .expect("carol sync child");

    let old_child_head = alice_local
        .domain_state(child_dom)
        .expect("c")
        .expect("c")
        .head();
    let old_child_secret = *alice_local
        .domain_phase_secret(child_dom, old_child_head)
        .expect("s")
        .expect("s")
        .expose_secret();

    // Remove Carol from PARENT, then run a benign SetDomainMeta on CHILD (not AdvanceParentAnchor!).
    alice_fab
        .apply_domain_control(
            parent_dom,
            DomainControlOp::RemoveMember {
                user: carol_user.user_id(),
            },
        )
        .await
        .expect("remove carol from parent");
    let new_child_head = alice_fab
        .apply_domain_control(
            child_dom,
            DomainControlOp::SetDomainMeta {
                label: Some("post-revocation".into()),
                app_tag: None,
            },
        )
        .await
        .expect("child set meta advances parent anchor");
    let new_child_secret = *alice_local
        .domain_phase_secret(child_dom, new_child_head)
        .expect("ns")
        .expect("ns")
        .expose_secret();
    assert_ne!(
        old_child_secret, new_child_secret,
        "S3: advancing child parent anchor across revocation MUST rotate PhaseSecret"
    );

    // Alice writes a confidential post-revocation record on child_dom.
    let secret_payload = RecordPayloadV1::Inline(
        InlinePayload::new(b"post-revocation-top-secret".to_vec()).expect("p"),
    );
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(4).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: alice_user.user_id(),
        creation_nonce: [8; 32],
        initial_content_root: Some(secret_payload.content_root()),
    };
    let (_obj_id, rec_id) = alice_fab
        .create_object(
            child_dom,
            spec,
            Some(secret_payload),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("create post-revocation obj");

    // Active member Bob syncs via production Sync (ZERO manual register_phase_secret!) and decrypts!
    bob_fab
        .sync_with_peer(alice_ep, parent_dom)
        .await
        .expect("bob sync parent post-rev");
    bob_fab
        .sync_with_peer(alice_ep, child_dom)
        .await
        .expect("bob sync child post-rev");
    let bob_rec = bob_fab
        .get_record(child_dom, rec_id)
        .await
        .expect("bob get")
        .expect("bob decrypted post-revocation record");
    assert_eq!(bob_rec.record_id, rec_id);

    // Revoked Carol MUST fail Sync and MUST NOT have the rotated key!
    assert!(carol_fab.sync_with_peer(alice_ep, child_dom).await.is_err());
    assert!(
        carol_local
            .domain_phase_secret(child_dom, new_child_head)
            .expect("carol check")
            .is_none()
    );

    // Part B: Pair two sibling devices for Alice (Dev B & Dev C) via real production PAIRING_ALPN,
    // then retire Dev C -> Alice's owned domains rotate PhaseSecret, Dev B recovers via Sync!
    let (_b2_ep, _b2_store, _dev_b_local, dev_b_fab, dev_b_tasks) =
        boot_uninitialized_node(&hub, &env, [104; 32], [204; 32]).await;
    let (_c2_ep, _c2_store, dev_c_local, dev_c_fab, dev_c_tasks) =
        boot_uninitialized_node(&hub, &env, [105; 32], [205; 32]).await;

    // Pair Dev B
    let offer_b = alice_fab.create_pairing_offer().await.expect("offer b");
    dev_b_fab
        .join_pairing(offer_b.clone())
        .await
        .expect("join b");
    alice_fab
        .approve_pairing(offer_b.offer.ceremony)
        .await
        .expect("approve b");
    let snap_b = dev_b_fab
        .enrollee_pairing_status()
        .await
        .expect("poll b")
        .expect("snap b");
    assert_eq!(snap_b.phase, peer_fabric::EnrolleePairingPhase::Enrolled);

    // Pair Dev C
    let offer_c = alice_fab.create_pairing_offer().await.expect("offer c");
    dev_c_fab
        .join_pairing(offer_c.clone())
        .await
        .expect("join c");
    alice_fab
        .approve_pairing(offer_c.offer.ceremony)
        .await
        .expect("approve c");
    let snap_c = dev_c_fab
        .enrollee_pairing_status()
        .await
        .expect("poll c")
        .expect("snap c");
    assert_eq!(snap_c.phase, peer_fabric::EnrolleePairingPhase::Enrolled);
    let dev_c_id = dev_c_local.local_device().expect("dev c").device_id();

    let pre_retire_head = alice_local
        .domain_state(parent_dom)
        .expect("p")
        .expect("p")
        .head();
    let pre_retire_secret = *alice_local
        .domain_phase_secret(parent_dom, pre_retire_head)
        .expect("s")
        .expect("s")
        .expose_secret();

    // Retire Device C -> MUST rotate parent_dom PhaseSecret automatically!
    alice_fab.retire_device(dev_c_id).await.expect("retire c");
    let post_retire_head = alice_local
        .domain_state(parent_dom)
        .expect("p")
        .expect("p")
        .head();
    let post_retire_secret = *alice_local
        .domain_phase_secret(parent_dom, post_retire_head)
        .expect("s")
        .expect("s")
        .expose_secret();
    assert_ne!(pre_retire_head, post_retire_head);
    assert_ne!(
        pre_retire_secret, post_retire_secret,
        "S3: retire_device MUST rotate PhaseSecret on owned domains"
    );

    let post_retire_payload =
        RecordPayloadV1::Inline(InlinePayload::new(b"after-device-c-retired".to_vec()).expect("p"));
    let spec2 = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(4).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: alice_user.user_id(),
        creation_nonce: [9; 32],
        initial_content_root: Some(post_retire_payload.content_root()),
    };
    let (_, rec2_id) = alice_fab
        .create_object(
            parent_dom,
            spec2,
            Some(post_retire_payload),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("post retire obj");

    // Active sibling Dev B syncs via production Sync (ZERO manual register_phase_secret) and reads!
    dev_b_fab
        .sync_with_peer(alice_ep, parent_dom)
        .await
        .expect("dev B sync");
    assert!(
        dev_b_fab
            .get_record(parent_dom, rec2_id)
            .await
            .expect("dev B read")
            .is_some()
    );
    // Retired Dev C MUST fail Sync and MUST NOT have post_retire_secret!
    assert!(
        dev_c_fab
            .sync_with_peer(alice_ep, parent_dom)
            .await
            .is_err()
    );
    assert!(
        dev_c_local
            .domain_phase_secret(parent_dom, post_retire_head)
            .expect("dev C check")
            .is_none()
    );

    for t in alice_tasks
        .into_iter()
        .chain(bob_tasks)
        .chain(carol_tasks)
        .chain(dev_b_tasks)
        .chain(dev_c_tasks)
    {
        t.abort();
    }
}

#[tokio::test]
async fn s4_pairing_prevents_post_join_hijack_forged_poll_and_replay_consumption() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2004, 1_700_000_000_000));

    let (alice_user, _alice_dev, alice_ep, _alice_local, alice_fab, alice_tasks) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (_enrollee_ep, _e_store, _e_local, enrollee_fab, enrollee_tasks) =
        boot_uninitialized_node(&hub, &env, [102; 32], [202; 32]).await;
    let (_mallory_user, mallory_dev, mallory_ep, mallory_local, _mallory_fab, mallory_tasks) =
        boot_node(&hub, &env, [9; 32], [99; 32], [109; 32], [209; 32]).await;

    let offer = alice_fab.create_pairing_offer().await.expect("offer");

    // 1. Legitimate enrollee joins first.
    let snap = enrollee_fab
        .join_pairing(offer.clone())
        .await
        .expect("enrollee join");
    assert_eq!(
        snap.phase,
        peer_fabric::EnrolleePairingPhase::ApproverVerified
    );

    // 2. Mallory attempts to hijack the already-bound ceremony with a signed Join -> MUST be Rejected!
    let hijack_join = PairingWireReq::Join {
        ceremony: offer.offer.ceremony,
        secret: offer.offer.secret.clone(),
        candidate_device: mallory_dev.device_id(),
        candidate_hpke: mallory_dev.hpke_public_key(),
        candidate_endpoint: mallory_ep,
        candidate_sig: PairingWireReq::sign_join(
            &mallory_dev,
            offer.offer.ceremony,
            &offer.offer.secret,
            mallory_ep,
        ),
    };
    let s1 = mallory_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(PAIRING_ALPN).expect("alpn"),
        )
        .await
        .expect("open hijack");
    s1.send_frame(Bytes::from(hijack_join.to_canonical_bytes()))
        .await
        .expect("send hijack");
    let r1 = PairingWireResp::from_canonical_bytes(&s1.recv_frame().await.expect("r1").expect("f"))
        .expect("dec r1");
    s1.close().await;
    assert!(
        matches!(r1, PairingWireResp::Rejected { .. }),
        "hijacking Join after Verified must be rejected"
    );

    // 3. Alice approves the legitimate enrollee.
    alice_fab
        .approve_pairing(offer.offer.ceremony)
        .await
        .expect("approve");

    // 4. Mallory attempts Join AFTER approval -> MUST be Rejected (never returns Approved on Join!).
    let s2 = mallory_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(PAIRING_ALPN).expect("alpn"),
        )
        .await
        .expect("open post-approve hijack");
    s2.send_frame(Bytes::from(hijack_join.to_canonical_bytes()))
        .await
        .expect("send post-approve hijack");
    let r2 = PairingWireResp::from_canonical_bytes(&s2.recv_frame().await.expect("r2").expect("f"))
        .expect("dec r2");
    s2.close().await;
    assert!(
        matches!(r2, PairingWireResp::Rejected { .. }),
        "Join after Approved must be rejected"
    );

    // 5. Mallory sends Poll impersonating enrollee's device_id but signed by Mallory -> Rejected!
    let forged_poll = PairingWireReq::Poll {
        ceremony: offer.offer.ceremony,
        secret: offer.offer.secret.clone(),
        candidate_device: snap.device,
        poll_nonce: [0x55; 32],
        candidate_sig: PairingWireReq::sign_poll(
            &mallory_dev,
            offer.offer.ceremony,
            &offer.offer.secret,
            &[0x55; 32],
        ),
    };
    let s3 = mallory_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(PAIRING_ALPN).expect("alpn"),
        )
        .await
        .expect("open forged poll");
    s3.send_frame(Bytes::from(forged_poll.to_canonical_bytes()))
        .await
        .expect("send forged poll");
    let r3 = PairingWireResp::from_canonical_bytes(&s3.recv_frame().await.expect("r3").expect("f"))
        .expect("dec r3");
    s3.close().await;
    assert!(
        matches!(r3, PairingWireResp::Rejected { .. }),
        "forged Poll signature must be rejected"
    );

    // 6. Legitimate enrollee polls -> decrypts HPKE-sealed bootstrap and becomes Enrolled!
    let enrolled = enrollee_fab
        .enrollee_pairing_status()
        .await
        .expect("poll")
        .expect("snap");
    assert_eq!(enrolled.phase, peer_fabric::EnrolleePairingPhase::Enrolled);
    assert_eq!(
        enrollee_fab.local_user().await.expect("enrolled user"),
        alice_user.user_id()
    );

    // 7. Subsequent Poll even with correct secret MUST be rejected (single-use consumed)!
    let s4 = mallory_local
        .raw_net()
        .open_raw_stream(
            alice_ep,
            AlpnId::try_from_bytes(PAIRING_ALPN).expect("alpn"),
        )
        .await
        .expect("open replay poll");
    let replay_poll = PairingWireReq::Poll {
        ceremony: offer.offer.ceremony,
        secret: offer.offer.secret.clone(),
        candidate_device: mallory_dev.device_id(),
        poll_nonce: [0x66; 32],
        candidate_sig: PairingWireReq::sign_poll(
            &mallory_dev,
            offer.offer.ceremony,
            &offer.offer.secret,
            &[0x66; 32],
        ),
    };
    s4.send_frame(Bytes::from(replay_poll.to_canonical_bytes()))
        .await
        .expect("send replay");
    let r4 = PairingWireResp::from_canonical_bytes(&s4.recv_frame().await.expect("r4").expect("f"))
        .expect("dec r4");
    s4.close().await;
    assert!(matches!(r4, PairingWireResp::Rejected { .. }));

    for t in alice_tasks
        .into_iter()
        .chain(enrollee_tasks)
        .chain(mallory_tasks)
    {
        t.abort();
    }
}

#[tokio::test]
async fn d1_d2_d3_d6_f03_f14_a5_protocol_and_consistency_invariants() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(2005, 1_700_000_000_000));

    let (alice_user, alice_dev, alice_ep, alice_local, alice_fab, alice_tasks) =
        boot_node(&hub, &env, [1; 32], [11; 32], [101; 32], [201; 32]).await;
    let (bob_user, bob_dev, bob_ep, bob_local, bob_fab, bob_tasks) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (outsider_user, _out_dev, outsider_ep, outsider_local, _out_fab, out_tasks) =
        boot_node(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    // Share user controls
    for uc in alice_local
        .user_control_records(alice_user.user_id())
        .expect("a")
        .into_iter()
        .chain(
            bob_local
                .user_control_records(bob_user.user_id())
                .expect("b"),
        )
        .chain(
            outsider_local
                .user_control_records(outsider_user.user_id())
                .expect("o"),
        )
    {
        let _ = alice_local.apply_user_control(uc.clone()).await;
        let _ = bob_local.apply_user_control(uc.clone()).await;
        let _ = outsider_local.apply_user_control(uc).await;
    }

    let domain = AccessDomainId::from_bytes([0x91; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::from([(bob_user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create domain");

    // --- D1: Sender-side membership check prevents leaking controls/records to non-member! ---
    let d1_res = alice_fab.sync_with_peer(outsider_ep, domain).await;
    assert!(d1_res.is_err(), "D1: sync to non-member must fail closed");
    assert!(
        outsider_local
            .domain_state(domain)
            .expect("out check")
            .is_none(),
        "D1: outsider must receive ZERO domain control records"
    );

    // --- D2: Partial-AOI peer sync MUST NOT discharge obligations outside shared_objects! ---
    bob_fab
        .sync_with_peer(alice_ep, domain)
        .await
        .expect("bob initial sync");
    let spec_a = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(4).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: alice_user.user_id(),
        creation_nonce: [1; 32],
        initial_content_root: None,
    };
    let (obj_a, _) = alice_fab
        .create_object(domain, spec_a, None, BoundedCanonicalSet::default())
        .await
        .expect("obj a");
    let spec_b = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(4).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: alice_user.user_id(),
        creation_nonce: [2; 32],
        initial_content_root: None,
    };
    let (_obj_b, rec_b) = alice_fab
        .create_object(domain, spec_b, None, BoundedCanonicalSet::default())
        .await
        .expect("obj b");
    // Bob restricts AOI to ONLY obj_a (excluding obj_b!)
    bob_fab
        .set_area_of_interest(AreaOfInterest {
            domain,
            scope: ObjectScope::Subset(CanonicalSet::singleton(obj_a)),
        })
        .await
        .expect("bob aoi");
    alice_fab
        .sync_with_peer(bob_ep, domain)
        .await
        .expect("alice sync partial bob");
    assert!(
        alice_fab
            .pending_obligations()
            .iter()
            .any(|o| o.record_id == rec_b),
        "D2: obligation for obj_b outside Bob's AOI MUST NOT be discharged!"
    );

    // --- F-03: Subordinate device unilateral SetManagementHost self-promotion rejected! ---
    let sub_dev = DeviceIdentity::from_seed(alice_user.user_id(), [0x44; 32]);
    let ucs_len = alice_local
        .user_control_records(alice_user.user_id())
        .expect("ucs")
        .len() as u64;
    let auth_sub = UserControlRecordV1::sign(
        &alice_user,
        ucs_len,
        UserControlOp::AuthorizeDevice {
            device: sub_dev.device_id(),
            hpke_pubkey: sub_dev.hpke_public_key(),
        },
    );
    alice_local
        .apply_user_control(auth_sub)
        .await
        .expect("auth sub");
    let set_host_a = UserControlRecordV1::sign(
        &alice_user,
        ucs_len + 1,
        UserControlOp::SetManagementHost {
            device: alice_dev.device_id(),
        },
    );
    alice_local
        .apply_user_control(set_host_a)
        .await
        .expect("set host a");
    let hijack_host = UserControlRecordV1::sign_by_device(
        &sub_dev,
        ucs_len + 2,
        UserControlOp::SetManagementHost {
            device: sub_dev.device_id(),
        },
    );
    assert!(
        alice_local.apply_user_control(hijack_host).await.is_err(),
        "F-03: subordinate device MUST NOT self-promote to management_host"
    );

    // --- F-14: WriteGrant cannot override SubkeyAuthorOnly ownership or survive member removal! ---
    let subkey_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.dir@1").expect("t"),
        write_policy: WritePolicy::SubkeyAuthorOnly {
            base: BaseWritePolicy::ManagersOnly,
        },
        dag_policy: DagPolicy::mergeable(4).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: alice_user.user_id(),
        creation_nonce: [3; 32],
        initial_content_root: None,
    };
    let (dir_obj, dir_gen) = alice_fab
        .create_object(domain, subkey_spec, None, BoundedCanonicalSet::default())
        .await
        .expect("subkey dir");
    let grant_id = WriteGrantId::from_bytes([0x66; 32]);
    let grant_phase = alice_fab
        .apply_domain_control(
            domain,
            DomainControlOp::IssueWriteGrant {
                grant: WriteGrantSpec {
                    grant_id,
                    grantee: bob_user.user_id(),
                    object: dir_obj,
                },
            },
        )
        .await
        .expect("issue write grant");
    let grant_secret = alice_local
        .domain_phase_secret(domain, grant_phase)
        .expect("gs")
        .expect("gs");
    // Bob tries to mutate ALICE's subkey using his WriteGrant -> MUST be Unauthorized!
    let alice_subkey = SubkeyClaimV1 {
        owner_user: alice_user.user_id(),
        nonce: [0x10; 32],
    };
    let p_hijack =
        RecordPayloadV1::Inline(InlinePayload::new(b"hijack-alice-subkey".to_vec()).expect("p"));
    let bob_subkey_attack = SignedRecordV1::seal_and_sign(
        RecordContextV1 {
            domain,
            object: dir_obj,
            author: bob_dev.device_ref(),
            policy_phase: grant_phase,
            parents: BoundedCanonicalSet::singleton(dir_gen).expect("s"),
            write_grant: Some(grant_id),
        },
        &RecordPlaintextV1::append(
            StorageEpoch::from_unix_ms(1_700_000_005_000),
            Some(alice_subkey),
            p_hijack,
            BoundedCanonicalSet::default(),
        )
        .expect("pt"),
        &grant_secret,
        ObjectNonce::from_bytes([5; 24]),
        &bob_dev,
    )
    .expect("seal subkey attack");
    assert_eq!(
        alice_local
            .admit_record_with_fabric_ops(bob_subkey_attack, AdmissionOrigin::Remote, Vec::new())
            .await
            .expect("admit subkey attack"),
        AcceptOutcome::DeterministicallyRejected(KernelError::SubkeyUnauthorized),
        "F-14: WriteGrant MUST NOT let Bob overwrite Alice's subkey in SubkeyAuthorOnly"
    );

    // --- A5: Retired device GossipFrameV1::Ephemeral MUST be dropped! ---
    let mut alice_events = alice_fab.watch();
    let bob_ucs_len = bob_local
        .user_control_records(bob_user.user_id())
        .expect("b ucs")
        .len() as u64;
    let retire_bob = UserControlRecordV1::sign(
        &bob_user,
        bob_ucs_len,
        UserControlOp::RetireDevice {
            device: bob_dev.device_id(),
        },
    );
    alice_local
        .apply_user_control(retire_bob)
        .await
        .expect("alice learns bob retired");
    // Bob (still knowing old phase secret before rotation) sends an ephemeral presence frame over gossip!
    let _ = bob_fab
        .publish_ephemeral(EphemeralPublishRequest {
            domain,
            channel: EphemeralChannel::new("chat.typing").expect("ch"),
            target: EphemeralTarget::Presence { object: None },
            payload: EphemeralPayload::new(b"ghost-typing".to_vec()).expect("p"),
        })
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    while let Ok(ev) = alice_events.try_recv() {
        assert!(
            !matches!(ev, FabricEvent::EphemeralReceived(ref m) if m.author == bob_dev.device_ref()),
            "A5: retired device Ephemeral frame MUST NOT be delivered"
        );
    }

    // --- D3: >4096 records sealed via HistorySealV1::Chunked survive cold-boot WAL replay! ---
    let d3_store = Arc::new(InMemoryRawStore::new());
    let d3_key = Arc::new(InMemoryKey::from_seed([0x55; 32]));
    let d3_ep = EndpointId::from_bytes([0x56; 32]);
    let d3_user = UserIdentity::from_seed([0x57; 32]);
    let d3_local = LocalNode::open_store(
        hub.register_endpoint(d3_ep),
        Arc::clone(&d3_store) as Arc<dyn RawStorePort>,
        Arc::clone(&d3_key) as Arc<dyn node_substrate::KeyPort>,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("d3 open");
    let _d3_dev = d3_local
        .initialize_identity(&d3_user, [0x58; 32])
        .await
        .expect("d3 init");
    let d3_fab = FabricNode::boot(Arc::clone(&d3_local), PeerCaps::default())
        .await
        .expect("d3 fab");
    let d3_dom = AccessDomainId::from_bytes([0x92; 32]);
    let d3_other = UserIdentity::from_seed([0x59; 32]).user_id();
    d3_fab
        .create_domain(DomainGenesisSpec {
            domain: d3_dom,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: BTreeMap::from([(d3_other, GrantableRole::Editor)]),
        })
        .await
        .expect("d3 dom");
    let d3_spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.log@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::author_chained(2).expect("cap"),
        flags: ObjectFlags::NONE,
        creator_user: d3_user.user_id(),
        creation_nonce: [0x5A; 32],
        initial_content_root: None,
    };
    let (d3_obj, mut last_rid) = d3_fab
        .create_object(d3_dom, d3_spec, None, BoundedCanonicalSet::default())
        .await
        .expect("d3 obj");
    let total_records = MAX_INLINE_SEAL_RECORDS + 40; // 4136 > 4096!
    for i in 1..total_records {
        last_rid = d3_fab
            .append_record(AppendRecordRequest {
                domain: d3_dom,
                object: d3_obj,
                parents: BoundedCanonicalSet::singleton(last_rid).expect("s"),
                subkey: None,
                payload: RecordPayloadV1::Inline(
                    InlinePayload::new((i as u64).to_le_bytes().to_vec()).expect("p"),
                ),
                retained_refs: BoundedCanonicalSet::default(),
            })
            .await
            .expect("d3 append");
    }
    // Remove member -> MUST automatically use HistorySealV1::Chunked (SealHistoryChunk)!
    d3_fab
        .apply_domain_control(d3_dom, DomainControlOp::RemoveMember { user: d3_other })
        .await
        .expect("d3 remove member with >4096 records");
    let d3_ctrls = d3_local.domain_control_records(d3_dom).expect("d3 ctrls");
    assert!(
        d3_ctrls
            .iter()
            .any(|c| matches!(c.history_seal, Some(HistorySealV1::Chunked { .. }))),
        "D3: >4096 records must produce HistorySealV1::Chunked"
    );
    // Cold-boot replay from durable snapshot MUST succeed with zero decode errors!
    let recovered_d3_store = d3_store.crash_and_recover();
    let d3_rebooted = LocalNode::open_store(
        hub.register_endpoint(EndpointId::from_bytes([0x5B; 32])),
        Arc::new(recovered_d3_store),
        d3_key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("D3: cold boot replay with >4096 sealed records MUST succeed!");
    assert_eq!(
        d3_rebooted
            .object_records_async(d3_dom, d3_obj)
            .await
            .expect("rebooted recs")
            .len(),
        total_records
    );

    // --- D6a + D6b + D6c: Order-independent seal eviction, retired-device sealed replay, takeover precedence ---
    let _ = GossipFrameV1::Ephemeral {
        target: EphemeralTarget::Presence { object: None },
        channel: EphemeralChannel::new("noop").expect("ch"),
        author: alice_dev.device_ref(),
        payload: EphemeralPayload::new(Vec::new()).expect("p"),
        signature: node_substrate::Ed25519Signature::from_bytes([0; 64]),
    };
    {
        let u_parent = UserIdentity::from_seed([0xA0; 32]);
        let d_parent = DeviceIdentity::from_seed(u_parent.user_id(), [0xB0; 32]);
        let u_owner = UserIdentity::from_seed([0xA1; 32]);
        let d_owner = DeviceIdentity::from_seed(u_owner.user_id(), [0xA2; 32]);
        let u_ed = UserIdentity::from_seed([0xA3; 32]);
        let d_ed = DeviceIdentity::from_seed(u_ed.user_id(), [0xA4; 32]);
        let u_arb = UserIdentity::from_seed([0xA5; 32]);
        let d_arb = DeviceIdentity::from_seed(u_arb.user_id(), [0xA6; 32]);

        let uc_parent = UserControlRecordV1::sign(
            &u_parent,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_parent.device_id(),
                hpke_pubkey: d_parent.hpke_public_key(),
            },
        );
        let uc_owner = UserControlRecordV1::sign(
            &u_owner,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_owner.device_id(),
                hpke_pubkey: d_owner.hpke_public_key(),
            },
        );
        let uc_ed_0 = UserControlRecordV1::sign(
            &u_ed,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_ed.device_id(),
                hpke_pubkey: d_ed.hpke_public_key(),
            },
        );
        let uc_ed_retire = UserControlRecordV1::sign(
            &u_ed,
            1,
            UserControlOp::RetireDevice {
                device: d_ed.device_id(),
            },
        );
        let uc_arb = UserControlRecordV1::sign(
            &u_arb,
            0,
            UserControlOp::AuthorizeDevice {
                device: d_arb.device_id(),
                hpke_pubkey: d_arb.hpke_public_key(),
            },
        );

        let p_dom = AccessDomainId::from_bytes([0xD1; 32]);
        let c_dom = AccessDomainId::from_bytes([0xD2; 32]);
        let p_gen = DomainControlRecordV1::sign(
            p_dom,
            None,
            0,
            0,
            None,
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: p_dom,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::Root,
                    founder: u_parent.user_id(),
                },
                initial_members: BTreeMap::from([
                    (u_owner.user_id(), GrantableRole::Editor),
                    (u_ed.user_id(), GrantableRole::Editor),
                    (u_arb.user_id(), GrantableRole::Manager),
                ]),
            },
            &d_parent,
        );
        let p0 = p_gen.control_id();
        let c_gen = DomainControlRecordV1::sign(
            c_dom,
            None,
            0,
            0,
            Some(p0),
            DomainControlOp::Genesis {
                spec: DomainGenesisV1 {
                    domain: c_dom,
                    visibility: DomainVisibility::PrivateEncrypted,
                    topology: DomainTopology::ManagedChild {
                        parent_domain: p_dom,
                        parent_control_anchor: p0,
                    },
                    founder: u_owner.user_id(),
                },
                initial_members: BTreeMap::from([
                    (u_ed.user_id(), GrantableRole::Editor),
                    (u_arb.user_id(), GrantableRole::Editor),
                ]),
            },
            &d_owner,
        );
        let c0 = c_gen.control_id();
        let c_succ = DomainControlRecordV1::sign(
            c_dom,
            Some(c0),
            1,
            0,
            Some(p0),
            DomainControlOp::SetDesignatedSuccessor {
                successor: Some(d_ed.device_ref()),
            },
            &d_owner,
        );
        let c1 = c_succ.control_id();

        let p_sec = PhaseSecret::from_bytes([0xDD; 32]);
        let o_spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("t"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(4).expect("cap"),
            flags: ObjectFlags::NONE,
            creator_user: u_owner.user_id(),
            creation_nonce: [0xD3; 32],
            initial_content_root: None,
        };
        let oid = o_spec.derive_object_id(c_dom);
        let r0 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: c_dom,
                object: oid,
                author: d_owner.device_ref(),
                policy_phase: c0,
                parents: BoundedCanonicalSet::default(),
                write_grant: None,
            },
            &RecordPlaintextV1::genesis(
                StorageEpoch::from_unix_ms(1_700_000_000_000),
                o_spec,
                None,
                BoundedCanonicalSet::default(),
            )
            .expect("pt"),
            &p_sec,
            ObjectNonce::from_bytes([1; 24]),
            &d_owner,
        )
        .expect("r0");
        let p_in = RecordPayloadV1::Inline(InlinePayload::new(b"sealed-in".to_vec()).expect("p"));
        let r_in = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: c_dom,
                object: oid,
                author: d_ed.device_ref(),
                policy_phase: c1,
                parents: BoundedCanonicalSet::singleton(r0.record_id()).expect("s"),
                write_grant: None,
            },
            &RecordPlaintextV1::append(
                StorageEpoch::from_unix_ms(1_700_000_001_000),
                None,
                p_in,
                BoundedCanonicalSet::default(),
            )
            .expect("pt"),
            &p_sec,
            ObjectNonce::from_bytes([2; 24]),
            &d_ed,
        )
        .expect("r_in");
        let p_out =
            RecordPayloadV1::Inline(InlinePayload::new(b"unsealed-out".to_vec()).expect("p"));
        let r_out = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain: c_dom,
                object: oid,
                author: d_ed.device_ref(),
                policy_phase: c1,
                parents: BoundedCanonicalSet::singleton(r_in.record_id()).expect("s"),
                write_grant: None,
            },
            &RecordPlaintextV1::append(
                StorageEpoch::from_unix_ms(1_700_000_002_000),
                None,
                p_out,
                BoundedCanonicalSet::default(),
            )
            .expect("pt"),
            &p_sec,
            ObjectNonce::from_bytes([3; 24]),
            &d_ed,
        )
        .expect("r_out");

        // Owner seals epoch 0 with a terminal FreezeEpoch carrying HistorySeal({r0, r_in}),
        // excluding r_out. Advisory designated_successor is d_ed, while parent grants single-seat
        // arbitration to d_arb on the certified FreezeEpoch base.
        let seal_set =
            BoundedCanonicalSet::try_new(vec![r0.record_id(), r_in.record_id()]).expect("seal");
        let c_freeze = DomainControlRecordV1::sign_with_seal(
            c_dom,
            Some(c1),
            2,
            0,
            Some(p0),
            DomainControlOp::FreezeEpoch {
                designated_successor: Some(d_ed.device_ref()),
            },
            Some(HistorySealV1::Inline(seal_set)),
            &d_owner,
        );
        let c2 = c_freeze.control_id();

        let p_rm_owner = DomainControlRecordV1::sign(
            p_dom,
            Some(p0),
            1,
            0,
            None,
            DomainControlOp::RemoveMember {
                user: u_owner.user_id(),
            },
            &d_parent,
        );
        let p1 = p_rm_owner.control_id();
        let p_grant = DomainControlRecordV1::sign(
            p_dom,
            Some(p1),
            2,
            0,
            None,
            DomainControlOp::AuthorizeChildTakeover {
                child_domain: c_dom,
                target_owner_epoch: NonZeroU64::MIN,
                base_control: c2,
                successor: d_arb.device_ref(),
            },
            &d_parent,
        );
        let p2 = p_grant.control_id();
        // Wrong-device claim by advisory successor d_ed referencing p2 MUST be rejected.
        let take_wrong_dev = DomainControlRecordV1::sign_with_seal(
            c_dom,
            Some(c2),
            3,
            1,
            Some(p2),
            DomainControlOp::ClaimTakeover {
                proof: TakeoverProof::new(p2),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
            &d_ed,
        );
        let take_arb = DomainControlRecordV1::sign_with_seal(
            c_dom,
            Some(c2),
            3,
            1,
            Some(p2),
            DomainControlOp::ClaimTakeover {
                proof: TakeoverProof::new(p2),
            },
            Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
            &d_arb,
        );

        // Replica 1: admits r_out BEFORE c_freeze/seal arrives -> retroactive seal eviction.
        let k1 = LocalNode::boot_from_store(
            d_owner.clone(),
            hub.register_endpoint(EndpointId::from_bytes([0xE1; 32])),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([0xE1; 32])),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("k1");
        for uc in [&uc_parent, &uc_owner, &uc_ed_0, &uc_arb] {
            k1.apply_user_control(uc.clone()).await.expect("k1 uc");
        }
        for dc in [&p_gen, &c_gen, &c_succ] {
            k1.apply_domain_control(dc.clone()).await.expect("k1 dc");
        }
        k1.register_phase_secret(c_dom, c0, p_sec.clone())
            .await
            .expect("s");
        k1.register_phase_secret(c_dom, c1, p_sec.clone())
            .await
            .expect("s");
        assert!(matches!(
            k1.admit_record_with_fabric_ops(r0.clone(), AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("r0"),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            k1.admit_record_with_fabric_ops(r_in.clone(), AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("r_in"),
            AcceptOutcome::Admitted { .. }
        ));
        assert!(matches!(
            k1.admit_record_with_fabric_ops(r_out.clone(), AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("r_out"),
            AcceptOutcome::Admitted { .. }
        ));
        for dc in [&c_freeze, &p_rm_owner, &p_grant] {
            k1.apply_domain_control(dc.clone()).await.expect("k1 p");
        }
        assert!(
            k1.apply_domain_control(take_wrong_dev.clone())
                .await
                .is_err(),
            "advisory successor d_ed without parent grant MUST be rejected"
        );
        k1.apply_domain_control(take_arb.clone())
            .await
            .expect("k1 arb");

        // Replica 2: learns RetireDevice(d_ed) FIRST, applies c_freeze + take_arb BEFORE records,
        // and replays r_in AFTER d_ed is retired.
        let k2 = LocalNode::boot_from_store(
            d_arb.clone(),
            hub.register_endpoint(EndpointId::from_bytes([0xE2; 32])),
            Arc::new(InMemoryRawStore::new()),
            Arc::new(InMemoryKey::from_seed([0xE2; 32])),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("k2");
        for uc in [&uc_parent, &uc_owner, &uc_ed_0, &uc_ed_retire, &uc_arb] {
            k2.apply_user_control(uc.clone()).await.expect("k2 uc");
        }
        for dc in [
            &p_gen,
            &c_gen,
            &c_succ,
            &c_freeze,
            &p_rm_owner,
            &p_grant,
            &take_arb,
        ] {
            k2.apply_domain_control(dc.clone()).await.expect("k2 dc");
        }
        assert!(k2.apply_domain_control(take_wrong_dev).await.is_err());
        k2.register_phase_secret(c_dom, c0, p_sec.clone())
            .await
            .expect("s");
        k2.register_phase_secret(c_dom, c1, p_sec).await.expect("s");
        assert!(matches!(
            k2.admit_record_with_fabric_ops(r0, AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("k2 r0"),
            AcceptOutcome::Admitted { .. }
        ));
        // r_in from now-retired d_ed is inside HistorySeal -> MUST still replay cleanly.
        assert!(matches!(
            k2.admit_record_with_fabric_ops(r_in.clone(), AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("k2 r_in"),
            AcceptOutcome::Admitted { .. }
        ));
        // r_out NOT in HistorySeal -> MUST be rejected.
        assert_eq!(
            k2.admit_record_with_fabric_ops(r_out, AdmissionOrigin::Remote, Vec::new())
                .await
                .expect("k2 r_out"),
            AcceptOutcome::DeterministicallyRejected(KernelError::ClosedPhase)
        );

        // Convergence: BOTH replicas have identical owner (u_arb) and identical admitted record set {r0, r_in} (r_out evicted from k1).
        assert_eq!(
            k1.domain_state(c_dom)
                .expect("d1")
                .expect("d1")
                .current_owner(),
            u_arb.user_id()
        );
        assert_eq!(
            k2.domain_state(c_dom)
                .expect("d2")
                .expect("d2")
                .current_owner(),
            u_arb.user_id()
        );
        let k1_ids: Vec<_> = k1
            .object_records(c_dom, oid)
            .expect("k1 recs")
            .into_iter()
            .map(|r| r.record_id)
            .collect();
        let k2_ids: Vec<_> = k2
            .object_records(c_dom, oid)
            .expect("k2 recs")
            .into_iter()
            .map(|r| r.record_id)
            .collect();
        assert_eq!(
            k1_ids, k2_ids,
            "D6a: out-of-order seal reconciliation must converge identically"
        );
        assert_eq!(k1_ids.len(), 2);
        assert!(k1_ids.contains(&r_in.record_id()));
    }

    for t in alice_tasks.into_iter().chain(bob_tasks).chain(out_tasks) {
        t.abort();
    }
}

#[tokio::test]
async fn manager_cannot_attach_history_seal_or_overwrite_grant_and_owner_preempts_fork() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(9001, 1_700_000_000_000));

    let owner_u = UserIdentity::from_seed([0xA1; 32]);
    let owner_d = DeviceIdentity::from_seed(owner_u.user_id(), [0xA2; 32]);
    let mgr_u = UserIdentity::from_seed([0xA3; 32]);
    let mgr_d = DeviceIdentity::from_seed(mgr_u.user_id(), [0xA4; 32]);

    let node = LocalNode::boot_from_store(
        owner_d.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xA5; 32])),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0xA5; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot");
    node.apply_user_control(UserControlRecordV1::sign(
        &owner_u,
        0,
        UserControlOp::AuthorizeDevice {
            device: owner_d.device_id(),
            hpke_pubkey: owner_d.hpke_public_key(),
        },
    ))
    .await
    .expect("uc owner");
    node.apply_user_control(UserControlRecordV1::sign(
        &mgr_u,
        0,
        UserControlOp::AuthorizeDevice {
            device: mgr_d.device_id(),
            hpke_pubkey: mgr_d.hpke_public_key(),
        },
    ))
    .await
    .expect("uc mgr");

    let dom = AccessDomainId::from_bytes([0xA6; 32]);
    let mut initial_members = BTreeMap::new();
    initial_members.insert(mgr_u.user_id(), GrantableRole::Manager);
    let dc0 = DomainControlRecordV1::sign(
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
                founder: owner_u.user_id(),
            },
            initial_members,
        },
        &owner_d,
    );
    let c0 = node.apply_domain_control(dc0).await.expect("dc0");

    // 1. Rogue Root Manager attempting to attach an empty HistorySeal to IssueJoinGrant MUST fail!
    let gid = node_substrate::InvitationId::from_bytes([0xA7; 32]);
    let rogue_seal_grant = DomainControlRecordV1::sign_with_seal(
        dom,
        Some(c0),
        1,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: node_substrate::JoinGrantSpec {
                grant_id: gid,
                issuer: mgr_d.device_ref(),
                role: GrantableRole::Viewer,
                audience: node_substrate::GrantAudience::Open { max_uses: None },
                include_history: true,
                expires_at_unix_secs: None,
            },
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
        &mgr_d,
    );
    assert!(matches!(
        node.apply_domain_control(rogue_seal_grant).await,
        Err(NodeError::Kernel(KernelError::Unauthorized))
    ));

    // 2. Legitimate Manager IssueJoinGrant at seq=1 succeeds, and Owner RemoveMember at seq=1
    // deterministically preempts the Manager tail!
    let mgr_grant_seq1 = DomainControlRecordV1::sign(
        dom,
        Some(c0),
        1,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: node_substrate::JoinGrantSpec {
                grant_id: gid,
                issuer: mgr_d.device_ref(),
                role: GrantableRole::Viewer,
                audience: node_substrate::GrantAudience::Open { max_uses: None },
                include_history: true,
                expires_at_unix_secs: None,
            },
        },
        &mgr_d,
    );
    let c1_mgr = node
        .apply_domain_control(mgr_grant_seq1.clone())
        .await
        .expect("mgr seq1");

    // Duplicate grant_id overwrite MUST be rejected.
    let dup_grant = DomainControlRecordV1::sign(
        dom,
        Some(c1_mgr),
        2,
        0,
        None,
        DomainControlOp::IssueJoinGrant {
            grant: node_substrate::JoinGrantSpec {
                grant_id: gid,
                issuer: mgr_d.device_ref(),
                role: GrantableRole::Editor,
                audience: node_substrate::GrantAudience::Open { max_uses: None },
                include_history: true,
                expires_at_unix_secs: None,
            },
        },
        &mgr_d,
    );
    assert!(matches!(
        node.apply_domain_control(dup_grant).await,
        Err(NodeError::Kernel(KernelError::InvalidControlChain))
    ));

    // Owner RemoveMember racing at seq=1 preempts Manager's seq=1!
    let owner_rm_seq1 = DomainControlRecordV1::sign_with_seal(
        dom,
        Some(c0),
        1,
        0,
        None,
        DomainControlOp::RemoveMember {
            user: mgr_u.user_id(),
        },
        Some(HistorySealV1::Inline(BoundedCanonicalSet::default())),
        &owner_d,
    );
    let _ = node
        .apply_domain_control(owner_rm_seq1)
        .await
        .expect("owner preempts manager seq1");
    assert_eq!(
        node.effective_role(dom, mgr_u.user_id()).expect("role"),
        None
    );
}
