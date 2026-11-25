//! Security regression tests for LayeredKernel Stage 4 hardening:
//! - P0-1: `RECOVERY_ALPN` requires armed single-use `assist_secret` + matching local user + active membership scope.
//! - P0-2: `INVITATION_ALPN` requires verified `claimer_sig` and enforces `include_history = false`.
//! - P1-10: `FetchChunks` blocks cross-domain blob chunk oracle.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::AlpnId;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy,
    CanonicalSet, DagPolicy, DeviceIdentity, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainVisibility, EndpointId, GrantAudience, INVITATION_ALPN,
    InvitationWireReq, InvitationWireResp, LocalNode, NodeError, ObjectFlags, ObjectGenesisV1,
    ObjectNonce, PhaseSecret, RECOVERY_ALPN, RecordBodyV1, RecordContextV1, RecordPayloadV1,
    RecordPlaintextV1, RecoveryWireReq, RecoveryWireResp, RetentionRef, Role, SignedRecordV1,
    SpaceId, StorageEpoch, TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WireValue,
    WritePolicy,
};
use peer_fabric::{DomainGenesisSpec, FabricFacade, FabricNode, PeerCaps, StorageClass};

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
    let dev = DeviceIdentity::from_seed(user.user_id, dev_seed);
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
            device: dev.device_id,
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth self dev");
    let fab = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps {
            storage_class: StorageClass::Durable,
            max_frame_bytes: 256 * 1024,
            protocol_flags: 1,
        },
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
    let (bob_user, _bob_dev, _bob_ep, bob_local, _bob_fab, bob_tasks) =
        boot_node(&hub, &env, [2; 32], [22; 32], [102; 32], [202; 32]).await;
    let (_new_user, _new_dev, _new_ep, _new_local, new_fab, new_tasks) =
        boot_node(&hub, &env, [3; 32], [33; 32], [103; 32], [203; 32]).await;

    let domain = AccessDomainId::from_bytes([0x44; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: vec![(alice_user.user_id, Role::Owner)],
        })
        .await
        .expect("alice domain");

    // 1. Unsolicited Start with random secret MUST be rejected fail-closed.
    let stream = bob_local
        .raw_net()
        .open_raw_stream(alice_ep, AlpnId::from_bytes(RECOVERY_ALPN))
        .await
        .expect("open recovery stream");
    let unsolicited = RecoveryWireReq::Start {
        user: alice_user.user_id,
        assist_secret: [0x99; 32],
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
        .open_raw_stream(alice_ep, AlpnId::from_bytes(RECOVERY_ALPN))
        .await
        .expect("open recovery stream 2");
    let wrong_user = RecoveryWireReq::Start {
        user: bob_user.user_id,
        assist_secret: assist.assist_secret,
    };
    stream2
        .send_frame(Bytes::from(wrong_user.to_canonical_bytes()))
        .await
        .expect("send wrong user");
    let resp2_bytes = stream2.recv_frame().await.expect("recv2").expect("frame2");
    let resp2 = RecoveryWireResp::from_canonical_bytes(&resp2_bytes).expect("decode resp2");
    assert!(matches!(resp2, RecoveryWireResp::Rejected { .. }));
    stream2.close().await;

    // 2b. Legitimate recovery by Alice succeeds once.
    new_fab
        .recover_identity_from_peer(alice_user.clone(), assist.clone())
        .await
        .expect("legitimate recovery succeeds");

    // 2c. Replaying the same single-use assist bundle MUST fail closed.
    let (_r_u, _r_d, _r_e, _r_l, replay_fab, replay_tasks) =
        boot_node(&hub, &env, [4; 32], [44; 32], [104; 32], [204; 32]).await;
    let replay_res = replay_fab
        .recover_identity_from_peer(alice_user, assist)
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

    let (alice_user, _alice_dev, alice_ep, _alice_local, alice_fab, alice_tasks) =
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
            initial_members: vec![(alice_user.user_id, Role::Owner)],
        })
        .await
        .expect("alice domain");

    let (_grant_id, bundle) = alice_fab
        .create_invitation(
            domain,
            Some(space),
            Role::Editor,
            GrantAudience::Targeted(bob_user.user_id),
            Some(2_000_000_000),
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
            .user_control_records(bob_user.user_id)
            .expect("uc"),
        claimer_device: bob_dev.device_ref(),
        claimer_endpoint: bob_ep,
        claimer_sig: forged_sig,
    };
    let s1 = mallory_local
        .raw_net()
        .open_raw_stream(alice_ep, AlpnId::from_bytes(INVITATION_ALPN))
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
        mallory_user.user_id
    );
    s1.close().await;

    // 2. Bob sends a properly signed claim -> MUST be admitted cleanly.
    let valid_sig = InvitationWireReq::sign_claim(&bob_dev, &invitation, bob_ep);
    let valid_req = InvitationWireReq {
        invitation,
        claimer_user_controls: bob_local
            .user_control_records(bob_user.user_id)
            .expect("uc"),
        claimer_device: bob_dev.device_ref(),
        claimer_endpoint: bob_ep,
        claimer_sig: valid_sig,
    };
    let s2 = bob_local
        .raw_net()
        .open_raw_stream(alice_ep, AlpnId::from_bytes(INVITATION_ALPN))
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
                parent_domain: None,
                parent_control_anchor: None,
                founder: user.user_id,
            },
            initial_members: vec![(user.user_id, Role::Owner)],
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

    let payload = RecordPayloadV1::Inline(b"classified-record".to_vec());
    let content_root = payload.content_root();
    let obj_genesis = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("type"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::Mergeable {
            max_parents_per_record: 4,
        },
        flags: ObjectFlags::NONE,
        creator_user: user.user_id,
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
            parents: CanonicalSet::default(),
            write_grant: None,
        },
        &RecordPlaintextV1 {
            storage_epoch: StorageEpoch::from_unix_ms(1_700_000_000_000),
            subkey: None,
            content_root,
            body: RecordBodyV1::Genesis {
                spec: obj_genesis,
                initial_payload: Some(payload),
            },
            retained_refs: CanonicalSet::default(),
        },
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
        node.local_device().expect("device after unlock").device_id,
        device.device_id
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
        .user_control_records(alice_user.user_id)
        .expect("a uc")
    {
        bob_local.apply_user_control(uc).await.expect("apply a");
    }
    for uc in bob_local
        .user_control_records(bob_user.user_id)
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
            initial_members: vec![
                (alice_user.user_id, Role::Owner),
                (bob_user.user_id, Role::Editor),
            ],
        })
        .await
        .expect("domain A");
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain: domain_b,
            visibility: DomainVisibility::PrivateEncrypted,
            parent_domain: None,
            initial_members: vec![(alice_user.user_id, Role::Owner)],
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
            .register_phase_secret(domain_a, cid, PhaseSecret::from_bytes(secret))
            .await
            .expect("bob secret a");
    }

    // Write external blobs in Domain A and Domain B.
    let write_external =
        |local: &Arc<LocalNode>, fab: &Arc<FabricNode>, domain: AccessDomainId, data: Vec<u8>| {
            let local = Arc::clone(local);
            let fab = Arc::clone(fab);
            let founder = alice_user.user_id;
            async move {
                let sid = local
                    .begin_blob_write(domain, BlobCompressionPolicy::default())
                    .expect("begin blob");
                local.write_blob_chunk(sid, &data).expect("write chunk");
                let (blob_ref, _lease) = local.commit_blob_write(sid).await.expect("commit blob");
                let payload = RecordPayloadV1::External(blob_ref.clone());
                let spec = ObjectGenesisV1 {
                    type_id: TypeId::new("core.file@1").expect("type"),
                    write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    dag_policy: DagPolicy::Mergeable {
                        max_parents_per_record: 4,
                    },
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
                        CanonicalSet::new(vec![RetentionRef::Blob(blob_ref.clone())]),
                    )
                    .await
                    .expect("create external obj");
                blob_ref.chunks[0].chunk_id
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
