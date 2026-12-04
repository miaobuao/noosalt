//! Adversarial Verification Suite: Isolated `Drop` Blind Store-and-Forward Subsystem
//! (custodian isolation, durable obligations, TTL expiry, and out-of-order PendingDependency cursors).
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU8, NonZeroU32};
use std::sync::Arc;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    BoundedCanonicalSet, DeviceIdentity, EndpointId, GcStepOutcome, GrantableRole, InlinePayload,
    LocalNode, PhaseSecret, RecordId, RecordPayloadV1, UserControlOp, UserControlRecordV1,
    UserIdentity,
};
use peer_fabric::{
    BlindCipherEnvelopeV1, BlindDhtNodeCardV1, BlindDropCustodianMode, BlindMailboxKeys,
    BlindPayloadV1, DEFAULT_BLIND_POW_DIFFICULTY_BITS, DEFAULT_DHT_ID_POW_BITS, DhtNodeId,
    DropEnvelopeV1, DropPutDecision, DropQuotaPolicy, DropTtlMs, FabricDataPlane, FabricEvent,
    FabricNode, KademliaRoutingTable, ObjectScope, OfflineDeliveryState, PeerCaps, ProtocolFlags,
    StorageClass, UserDropPayloadV1, WireValue, derive_dht_node_id, derive_domain_blind_mailbox,
    derive_user_blind_mailbox, derive_user_drop_bucket, solve_dht_id_pow, solve_first_write_pow,
};
use space_fs::FsPath;
use space_os::{
    AccessDomainId, BaseWritePolicy, CanonicalSet, DagPolicy, DomainControlOp, DomainGenesisSpec,
    ObjectFlags, ObjectGenesisV1, SpaceOs, TypeId,
};

struct DropTestNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    store: InMemoryRawStore,
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    os: Arc<SpaceOs>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for DropTestNode {
    fn drop(&mut self) {
        for h in &self.tasks {
            h.abort();
        }
    }
}

async fn boot_drop_node(
    hub: &InMemoryNetHub,
    user_seed: u8,
    dev_seed: u8,
    endpoint_tag: u8,
    storage_class: StorageClass,
    store: InMemoryRawStore,
    env: Arc<DeterministicEnv>,
) -> DropTestNode {
    let user = UserIdentity::from_seed([user_seed; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [dev_seed; 32]);
    let endpoint = EndpointId::from_bytes([endpoint_tag; 32]);
    let net = hub.register_endpoint(endpoint);
    let key = Arc::new(InMemoryKey::from_seed([endpoint_tag.wrapping_add(120); 32]));
    let local = LocalNode::boot_from_store(
        device.clone(),
        net,
        Arc::new(store.clone()),
        key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local");

    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: device.device_id(),
            hpke_pubkey: device.hpke_public_key(),
        },
    );
    local.apply_user_control(uc).await.expect("auth own device");

    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            storage_class,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric");
    let tasks = fabric.spawn_handlers();
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);

    DropTestNode {
        user,
        device,
        endpoint,
        store,
        local,
        fabric,
        os,
        tasks,
    }
}

async fn reboot_drop_node(
    hub: &InMemoryNetHub,
    old: &DropTestNode,
    storage_class: StorageClass,
    env: Arc<DeterministicEnv>,
) -> DropTestNode {
    let recovered_store = old.store.crash_and_recover();
    let net = hub.register_endpoint(old.endpoint);
    let key = Arc::new(InMemoryKey::from_seed(
        [old.endpoint.as_bytes()[0].wrapping_add(120); 32],
    ));
    let local = LocalNode::boot_from_store(
        old.device.clone(),
        net,
        Arc::new(recovered_store.clone()),
        key,
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("reboot local");
    let fabric = FabricNode::boot(
        Arc::clone(&local),
        PeerCaps::new(
            storage_class,
            NonZeroU32::new(48 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("reboot fabric");
    let tasks = fabric.spawn_handlers();
    let os = SpaceOs::new(Arc::clone(&fabric) as Arc<dyn FabricDataPlane>);
    DropTestNode {
        user: old.user.clone(),
        device: old.device.clone(),
        endpoint: old.endpoint,
        store: recovered_store,
        local,
        fabric,
        os,
        tasks,
    }
}

async fn exchange_all_user_controls(nodes: &[&DropTestNode]) {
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

async fn share_root_domain(owner: &DropTestNode, peers: &[&DropTestNode], domain: AccessDomainId) {
    let dom = owner
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    for peer in peers {
        for dc in dom.control_records_topo() {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply dc");
            let cid = dc.control_id();
            if let Some(sec) = owner.local.domain_phase_secret(domain, cid).expect("sec") {
                peer.local
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("reg sec");
            }
        }
        peer.fabric.join_domain_topic(domain).await.expect("join");
    }
}

fn domain_mailbox(node: &DropTestNode, domain: AccessDomainId) -> BlindMailboxKeys {
    let head = node
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists")
        .head();
    let secret = node
        .local
        .domain_phase_secret(domain, head)
        .expect("sec")
        .expect("phase secret");
    derive_domain_blind_mailbox(domain, &secret)
}

fn user_mailbox(
    node: &DropTestNode,
    domain: AccessDomainId,
    recipient: node_substrate::UserId,
) -> BlindMailboxKeys {
    let head = node
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists")
        .head();
    let secret = node
        .local
        .domain_phase_secret(domain, head)
        .expect("sec")
        .expect("phase secret");
    derive_user_blind_mailbox(domain, &secret, recipient)
}

async fn yield_until(mut cond: impl FnMut() -> bool) {
    for _ in 0..80 {
        if cond() {
            return;
        }
        tokio::task::yield_now().await;
    }
}

async fn yield_until_async<F, Fut>(mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..80 {
        if cond().await {
            return;
        }
        tokio::task::yield_now().await;
    }
}

/// Test 1: Private Subdomain Offline HPKE Onboarding (`drop-user`), Blind Delivery (`drop-domain`),
/// `VerifiedBlindScope` (`OuterAuthenticated` / zero custodian decryption), live zero-polling push,
/// and live HPKE `PhaseSecretUpdate` + `GovernanceProposal` delivery.
#[tokio::test]
async fn private_subdomain_offline_hpke_onboarding_and_blind_drop_delivery() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(201, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        1,
        11,
        1,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let carol = boot_drop_node(
        &hub,
        2,
        22,
        2,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        3,
        33,
        3,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let outsider = boot_drop_node(
        &hub,
        4,
        44,
        4,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &carol, &custodian, &outsider]).await;

    // 1. Create parent Space domain with {Alice, Carol, Custodian} (Outsider NOT a member!).
    let parent_domain = AccessDomainId::from_bytes([0xA0; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (carol.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("create parent");
    share_root_domain(&alice, &[&carol, &custodian], parent_domain).await;

    // 2. Carol goes completely offline (partitioned from Alice & Custodian).
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    hub.set_partition(custodian.endpoint, carol.endpoint, true);

    // 3. Alice creates a private managed child domain {Alice, Carol} — Custodian is NOT a member!
    let child_domain = AccessDomainId::from_bytes([0xB1; 32]);
    let child_handle = alice
        .os
        .create_child_domain(
            parent_domain,
            child_domain,
            "Secret Board",
            "/secret",
            BTreeMap::from([(carol.user.user_id(), GrantableRole::Viewer)]),
            [0x11; 32],
        )
        .await
        .expect("create private child");
    let ns_alice = alice.os.namespace();
    ns_alice
        .write(
            &FsPath::parse("/secret/plan.txt").expect("path"),
            b"top-secret offline payload",
        )
        .await
        .expect("write secret file");

    // 4. Alice sends Carol an HPKE `ChildDomainInvite` via Custodian's `drop-user` bucket!
    let child_state = alice
        .local
        .domain_state(child_domain)
        .expect("state")
        .expect("exists");
    let mut phase_secrets = BTreeMap::new();
    for dc in child_state.control_records_topo() {
        let cid = dc.control_id();
        if let Some(sec) = alice
            .local
            .domain_phase_secret(child_domain, cid)
            .expect("sec")
        {
            phase_secrets.insert(cid, sec);
        }
    }
    let invite_payload = UserDropPayloadV1::ChildDomainInvite {
        child_domain,
        parent_domain,
        domain_controls: child_state
            .control_records_topo()
            .into_iter()
            .cloned()
            .collect(),
        phase_secrets,
        root_object: Some(child_handle.root_dir),
    };
    let invite_decision = alice
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &invite_payload,
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("drop hpke invite");
    match invite_decision {
        DropPutDecision::Accepted { ack, seq, .. } => {
            assert_eq!(seq.get(), 1);
            assert!(matches!(
                ack.ack().scope(),
                peer_fabric::AckScope::DropBucket(_)
            ));
            assert_eq!(ack.ttl_ms().get(), 60_000);
        }
        other => panic!("expected Accepted, got {other:?}"),
    }

    // 5. Alice uploads private child records blindly to Custodian's self-certifying domain mailbox!
    let child_keys = domain_mailbox(&alice, child_domain);
    let child_records = alice
        .local
        .domain_records_async(child_domain)
        .await
        .expect("recs");
    assert!(child_records.len() >= 2);
    for rec in &child_records {
        let dec = alice
            .fabric
            .drop_put(
                custodian.endpoint,
                &child_keys,
                DropEnvelopeV1::DomainRecord(rec.clone()),
                DropTtlMs::new(60_000).expect("ttl"),
            )
            .await
            .expect("drop put child rec");
        assert!(matches!(dec, DropPutDecision::Accepted { .. }));
    }

    // 6. Verify Custodian BLINDNESS & self-certifying write authentication:
    //    - Custodian has ZERO child_domain state and ZERO child phase secrets.
    assert!(
        custodian
            .local
            .domain_state(child_domain)
            .expect("dom")
            .is_none()
    );
    //    - Outsider lacking `child_keys.write_sk` targeting `child_keys.mailbox_id` MUST be Rejected!
    let outsider_fake_keys =
        derive_domain_blind_mailbox(child_domain, &PhaseSecret::from_bytes([0xEE; 32]));
    let mut forged_env = BlindCipherEnvelopeV1::seal(
        &outsider_fake_keys,
        &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainRecord(
            child_records[0].clone(),
        ))),
        0,
    )
    .expect("seal outsider");
    forged_env.mailbox_id = child_keys.mailbox_id;
    let (outsider_put, _) = outsider
        .fabric
        .drop_put_raw_blind(
            custodian.endpoint,
            forged_env,
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("outsider put");
    assert_eq!(outsider_put, DropPutDecision::Rejected);
    //    - Tampered outer `write_sig` MUST be rejected with Rejected!
    let mut tampered_outer = BlindCipherEnvelopeV1::seal(
        &child_keys,
        &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainRecord(
            child_records[0].clone(),
        ))),
        solve_first_write_pow(
            child_keys.mailbox_id,
            child_keys.write_vk,
            DEFAULT_BLIND_POW_DIFFICULTY_BITS,
        ),
    )
    .expect("seal outer");
    tampered_outer.write_sig = peer_fabric::Ed25519Signature::from_bytes([0xEE; 64]);
    let (tampered_put, _) = alice
        .fabric
        .drop_put_raw_blind(
            custodian.endpoint,
            tampered_outer,
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("tampered put");
    assert_eq!(tampered_put, DropPutDecision::Rejected);

    // 7. Alice now goes offline; Carol comes online and connects ONLY to Custodian (zero polling)!
    hub.set_partition(alice.endpoint, custodian.endpoint, true);
    hub.set_partition(custodian.endpoint, carol.endpoint, false);

    let carol_user_keys = user_mailbox(&carol, parent_domain, carol.user.user_id());
    let carol_user_bucket = carol_user_keys.mailbox_id;
    let mut carol_events = carol.fabric.watch();
    let sub_invite = carol
        .fabric
        .subscribe_drop(custodian.endpoint, vec![carol_user_keys.clone()])
        .await
        .expect("carol subscribe user inbox");
    yield_until(|| {
        carol
            .local
            .domain_state(child_domain)
            .ok()
            .flatten()
            .is_some()
    })
    .await;
    sub_invite.abort();

    // Now Carol derives `child_keys` locally from the onboarded child phase secret and subscribes!
    let carol_child_keys = domain_mailbox(&carol, child_domain);
    assert_eq!(carol_child_keys.mailbox_id, child_keys.mailbox_id);
    let sub_handle = carol
        .fabric
        .subscribe_drop(
            custodian.endpoint,
            vec![carol_user_keys.clone(), carol_child_keys],
        )
        .await
        .expect("carol subscribe drop");

    yield_until_async(|| async {
        carol
            .local
            .domain_records_async(child_domain)
            .await
            .map(|r| r.len() >= child_records.len())
            .unwrap_or(false)
    })
    .await;

    // Carol can now mount & read Alice's private secret file even though Alice is OFFLINE!
    carol
        .os
        .mount_space(
            child_domain,
            child_handle.root_dir,
            FsPath::parse("/secret").expect("mp"),
        )
        .expect("mount");
    let ns_carol = carol.os.namespace();
    let content = ns_carol
        .read(&FsPath::parse("/secret/plan.txt").expect("p"))
        .await
        .expect("carol read secret");
    assert_eq!(content, b"top-secret offline payload");

    // Verify DropUserPayloadReceived event fired for ChildDomainInvite!
    let mut saw_invite_ev = false;
    while let Ok(ev) = carol_events.try_recv() {
        if matches!(
            ev,
            FabricEvent::DropUserPayloadReceived { payload, .. }
                if matches!(*payload, UserDropPayloadV1::ChildDomainInvite { .. })
        ) {
            saw_invite_ev = true;
        }
    }
    assert!(saw_invite_ev, "Carol must observe HPKE ChildDomainInvite");

    // 8. Live zero-polling push + live HPKE `PhaseSecretUpdate` & `GovernanceProposal` via `drop-user`!
    //    Alice reconnects to Custodian (still partitioned from Carol!), uploads a new record,
    //    rotates the child phase, and pushes both `PhaseSecretUpdate` and `GovernanceProposal`.
    hub.set_partition(alice.endpoint, custodian.endpoint, false);
    let before_ids: BTreeSet<_> = child_records.iter().map(|r| r.record_id()).collect();
    ns_alice
        .write(
            &FsPath::parse("/secret/plan.txt").expect("path"),
            b"live zero-polling push update",
        )
        .await
        .expect("write v2");
    let latest_recs = alice
        .local
        .domain_records_async(child_domain)
        .await
        .expect("latest");
    let new_rec = latest_recs
        .into_iter()
        .find(|r| !before_ids.contains(&r.record_id()))
        .expect("newly written v2 record");
    let push_dec = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &child_keys,
            DropEnvelopeV1::DomainRecord(new_rec),
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("live push put");
    assert!(matches!(push_dec, DropPutDecision::Accepted { .. }));

    // Rotate the child domain phase and deliver the rotated secret live via HPKE `drop-user`.
    let rotated_head = alice
        .fabric
        .apply_domain_control(child_domain, DomainControlOp::RotatePhase)
        .await
        .expect("rotate child phase");
    let rotated_dc = alice
        .local
        .domain_control_records(child_domain)
        .expect("dcs")
        .into_iter()
        .find(|dc| dc.control_id() == rotated_head)
        .expect("rotated dc");
    let rotated_secret = alice
        .local
        .domain_phase_secret(child_domain, rotated_head)
        .expect("rotated sec")
        .expect("rotated secret exists");
    let phase_update_dec = alice
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &UserDropPayloadV1::PhaseSecretUpdate {
                domain: child_domain,
                domain_controls: vec![rotated_dc],
                phase_secrets: BTreeMap::from([(rotated_head, rotated_secret.clone())]),
            },
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("send phase secret update hpke");
    assert!(matches!(phase_update_dec, DropPutDecision::Accepted { .. }));

    // Also deliver a live `GovernanceProposal` over HPKE `drop-user`.
    let proposal_id = RecordId::from_bytes([0x66; 32]);
    let proposal_dec = alice
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &UserDropPayloadV1::GovernanceProposal {
                domain: child_domain,
                proposal_id,
                payload: b"promote-carol-to-editor".to_vec(),
            },
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("send governance proposal hpke");
    assert!(matches!(proposal_dec, DropPutDecision::Accepted { .. }));

    // Carol receives ALL live pushes immediately over the existing Drop(Subscribe) stream!
    yield_until(|| {
        carol
            .fabric
            .drop_cursor(custodian.endpoint, carol_user_bucket)
            .is_some_and(|c| c.last_seq() >= 3)
            && carol
                .local
                .domain_phase_secret(child_domain, rotated_head)
                .ok()
                .flatten()
                .is_some()
    })
    .await;
    yield_until_async(|| async {
        carol
            .local
            .domain_records_async(child_domain)
            .await
            .map(|r| r.len() > child_records.len())
            .unwrap_or(false)
    })
    .await;
    let updated = ns_carol
        .read(&FsPath::parse("/secret/plan.txt").expect("p"))
        .await
        .expect("read v2");
    assert_eq!(updated, b"live zero-polling push update");
    assert_eq!(
        carol
            .local
            .domain_state(child_domain)
            .expect("dom")
            .expect("exists")
            .head(),
        rotated_head,
        "HPKE PhaseSecretUpdate must advance child domain head live on Carol"
    );
    assert_eq!(
        carol
            .local
            .domain_phase_secret(child_domain, rotated_head)
            .expect("sec")
            .expect("rotated secret registered")
            .expose_secret(),
        rotated_secret.expose_secret(),
        "HPKE PhaseSecretUpdate must register rotated PhaseSecret live on Carol"
    );
    let mut saw_phase_update_ev = false;
    let mut saw_proposal_ev = false;
    while let Ok(ev) = carol_events.try_recv() {
        if let FabricEvent::DropUserPayloadReceived { payload, .. } = ev {
            match *payload {
                UserDropPayloadV1::PhaseSecretUpdate { domain, .. } if domain == child_domain => {
                    saw_phase_update_ev = true;
                }
                UserDropPayloadV1::GovernanceProposal {
                    domain,
                    proposal_id: pid,
                    payload: body,
                } if domain == child_domain
                    && pid == proposal_id
                    && body == b"promote-carol-to-editor" =>
                {
                    saw_proposal_ev = true;
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_phase_update_ev,
        "Carol must observe live HPKE PhaseSecretUpdate event"
    );
    assert!(
        saw_proposal_ev,
        "Carol must observe live HPKE GovernanceProposal event"
    );

    sub_handle.abort();
}

/// Test 2: Deadlock-free HRW candidate selection + `OfflineDeliveryObligation` honesty:
/// - Normal `Durable` peer sync NEVER satisfies `OfflineDeliveryObligation`.
/// - `CustodianCovered` is NEVER conflated with `RecipientDelivered`.
/// - Wall-clock jump NEVER expires `CustodianCovered`; monotonic TTL expiry explicitly transitions
///   to `DeliveryWindowExpired` and survives crash/restart without reusing expired acks.
/// - Renewal + recipient sync transitions to `RecipientDelivered`.
#[tokio::test]
async fn offline_delivery_obligation_honesty_hrw_selection_and_ttl_expiry_renewal() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        10,
        110,
        10,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let bob = boot_drop_node(
        &hub,
        11,
        111,
        11,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let carol = boot_drop_node(
        &hub,
        12,
        112,
        12,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        13,
        113,
        13,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let ephemeral = EndpointId::from_bytes([14; 32]);
    exchange_all_user_controls(&[&alice, &bob, &carol, &custodian]).await;

    // 1. Verify Kademlia routing table active-only & XOR-distance ordering:
    //    excludes `self`, `Ephemeral`, and `Off`/`Draining`; ranks strictly by XOR distance.
    let test_bucket = derive_user_drop_bucket(
        AccessDomainId::from_bytes([0xC0; 32]),
        &PhaseSecret::from_bytes([0xC0; 32]),
        carol.user.user_id(),
    );
    let alice_dht_id = derive_dht_node_id(
        alice.endpoint,
        solve_dht_id_pow(alice.endpoint, DEFAULT_DHT_ID_POW_BITS),
    );
    let mut rt = KademliaRoutingTable::new(alice_dht_id);
    let card_self = BlindDhtNodeCardV1::sign(
        alice.endpoint,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        1,
        vec!["1.1.1.1:4433".to_owned()],
        &node_substrate::SigningKeyPair::from_seed([0xA1; 32]),
    );
    let card_eph = BlindDhtNodeCardV1::sign(
        ephemeral,
        StorageClass::Ephemeral,
        BlindDropCustodianMode::Active,
        1,
        vec!["1.1.2.1:4433".to_owned()],
        &node_substrate::SigningKeyPair::from_seed([0xA2; 32]),
    );
    let card_off = BlindDhtNodeCardV1::sign(
        bob.endpoint,
        StorageClass::Durable,
        BlindDropCustodianMode::Off,
        1,
        vec!["1.1.3.1:4433".to_owned()],
        &node_substrate::SigningKeyPair::from_seed([0xA3; 32]),
    );
    let card_custodian = BlindDhtNodeCardV1::sign(
        custodian.endpoint,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        1,
        vec!["1.1.4.1:4433".to_owned()],
        &node_substrate::SigningKeyPair::from_seed([0xA4; 32]),
    );
    let card_peer = BlindDhtNodeCardV1::sign(
        EndpointId::from_bytes([15; 32]),
        StorageClass::Intermittent,
        BlindDropCustodianMode::Active,
        1,
        vec!["1.1.5.1:4433".to_owned()],
        &node_substrate::SigningKeyPair::from_seed([0xA5; 32]),
    );
    for c in [
        card_self,
        card_eph,
        card_off,
        card_custodian.clone(),
        card_peer.clone(),
    ] {
        let _ = rt.ingest_card(alice.endpoint, c, None, true, 1_000);
    }
    let target_id = DhtNodeId::from_bucket_id(test_bucket);
    let selected = rt.closest_contacts(target_id, 3, Some(alice.endpoint));
    assert_eq!(selected.len(), 2);
    let mut expected = [
        (
            target_id.xor_distance(&card_custodian.dht_node_id()),
            card_custodian.endpoint,
        ),
        (
            target_id.xor_distance(&card_peer.dht_node_id()),
            card_peer.endpoint,
        ),
    ];
    expected.sort_unstable();
    assert_eq!(selected[0].card.endpoint, expected[0].1);
    assert_eq!(selected[1].card.endpoint, expected[1].1);

    // 2. Setup 3-person private group {Alice, Bob (Durable), Carol (offline)} under parent Space
    let parent_domain = AccessDomainId::from_bytes([0xC1; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent");
    share_root_domain(&alice, &[&bob, &carol, &custodian], parent_domain).await;

    let group_domain = AccessDomainId::from_bytes([0xC2; 32]);
    let _group_handle = alice
        .os
        .create_child_domain(
            parent_domain,
            group_domain,
            "3-Person Private",
            "/grp",
            BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
            ]),
            [0x22; 32],
        )
        .await
        .expect("group");
    share_root_domain(&alice, &[&bob, &carol], group_domain).await;

    // Carol goes offline!
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    hub.set_partition(bob.endpoint, carol.endpoint, true);

    let ns_alice = alice.os.namespace();
    ns_alice
        .write(
            &FsPath::parse("/grp/msg.txt").expect("p"),
            b"for offline carol",
        )
        .await
        .expect("write");
    let rec = alice
        .local
        .domain_records_async(group_domain)
        .await
        .expect("recs")
        .last()
        .expect("last")
        .clone();
    let group_keys = domain_mailbox(&alice, group_domain);
    let bucket = group_keys.mailbox_id;
    let mut expected_recips = BTreeSet::new();
    expected_recips.insert(carol.user.user_id());

    alice
        .fabric
        .register_offline_obligation(
            rec.record_id(),
            group_domain,
            parent_domain,
            bucket,
            Some(rec.context.object),
            expected_recips,
            NonZeroU8::new(1).expect("nz"),
        )
        .await
        .expect("register offline obl");

    // 3. Online Durable peer Bob syncs & then goes offline ->
    //    OfflineDeliveryObligation MUST remain Pending!
    alice
        .fabric
        .sync_with_peer(bob.endpoint, group_domain)
        .await
        .expect("sync bob");
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    let obl_after_bob = alice
        .fabric
        .offline_obligation(rec.record_id())
        .expect("obl");
    assert!(
        matches!(obl_after_bob.state, OfflineDeliveryState::Pending { .. }),
        "Durable peer alone MUST NEVER satisfy OfflineDeliveryObligation"
    );

    // 4. Fulfill via blind Drop custodian (TTL = 5_000ms) -> transitions to CustodianCovered (NOT RecipientDelivered!)
    let state = alice
        .fabric
        .fulfill_offline_obligation_via_drop(
            rec.record_id(),
            &group_keys,
            DropEnvelopeV1::DomainRecord(rec.clone()),
            DropTtlMs::new(5_000).expect("ttl"),
            &[custodian.endpoint],
        )
        .await
        .expect("fulfill via drop");
    assert!(
        matches!(state, OfflineDeliveryState::CustodianCovered { .. }),
        "Must be CustodianCovered, NEVER conflated with RecipientDelivered"
    );

    // 5. Untrusted wall-clock jump (+10 years) MUST NOT expire CustodianCovered!
    env.jump_wall_clock_ms(1_700_000_000_000 + 315_360_000_000);
    let changed_wall = alice
        .fabric
        .refresh_offline_obligations()
        .await
        .expect("refresh wall");
    assert!(changed_wall.is_empty());
    assert!(matches!(
        alice
            .fabric
            .offline_obligation(rec.record_id())
            .expect("obl")
            .state,
        OfflineDeliveryState::CustodianCovered { .. }
    ));

    // 6. Monotonic TTL expires BEFORE Carol comes online -> explicit DeliveryWindowExpired!
    env.advance_ms(6_000);
    let changed_exp = alice
        .fabric
        .refresh_offline_obligations()
        .await
        .expect("refresh exp");
    assert_eq!(changed_exp.len(), 1);
    assert!(matches!(
        changed_exp[0].1,
        OfflineDeliveryState::DeliveryWindowExpired { .. }
    ));

    // 7. Crash & restart Alice: DeliveryWindowExpired MUST survive and NEVER reuse expired ack!
    let alice_restarted =
        reboot_drop_node(&hub, &alice, StorageClass::Durable, Arc::clone(&env)).await;
    assert!(matches!(
        alice_restarted
            .fabric
            .offline_obligation(rec.record_id())
            .expect("persisted obl")
            .state,
        OfflineDeliveryState::DeliveryWindowExpired { .. }
    ));

    // 8. Renew via Drop -> back to CustodianCovered; then Carol comes online & syncs -> RecipientDelivered!
    let renewed = alice_restarted
        .fabric
        .fulfill_offline_obligation_via_drop(
            rec.record_id(),
            &group_keys,
            DropEnvelopeV1::DomainRecord(rec.clone()),
            DropTtlMs::new(10_000).expect("ttl"),
            &[custodian.endpoint],
        )
        .await
        .expect("renew");
    assert!(matches!(
        renewed,
        OfflineDeliveryState::CustodianCovered { .. }
    ));

    hub.set_partition(alice_restarted.endpoint, carol.endpoint, false);
    alice_restarted
        .fabric
        .sync_with_peer(carol.endpoint, group_domain)
        .await
        .expect("sync carol");
    let final_obl = alice_restarted
        .fabric
        .offline_obligation(rec.record_id())
        .expect("final obl");
    assert_eq!(
        final_obl.state,
        OfflineDeliveryState::RecipientDelivered,
        "Expected RecipientDelivered after Carol synced, got {:?}",
        final_obl.state
    );
    assert!(
        final_obl
            .delivered_recipients
            .contains(&carol.user.user_id()),
        "Expected Carol in delivered_recipients"
    );
}

/// Test 3: Commitment-first quota + L2 `RetentionPin` protection:
/// - Active pinned Drop items are NEVER evicted early under quota pressure; new puts get `QuotaExceeded`.
/// - Active pinned Drop items survive GC, untrusted wall-clock jumps, AND custodian crash/restart.
/// - Once monotonic TTL expires, expired item is safely swept, new put succeeds, and L2 GC reclaims old chunk.
#[tokio::test]
async fn commitment_first_quota_never_evicts_active_pins_and_reclaims_after_ttl() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(203, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        20,
        120,
        20,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        21,
        121,
        21,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &custodian]).await;

    let parent_domain = AccessDomainId::from_bytes([0xD1; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([(custodian.user.user_id(), GrantableRole::Viewer)]),
        })
        .await
        .expect("parent");
    share_root_domain(&alice, &[&custodian], parent_domain).await;

    let p1_payload = RecordPayloadV1::Inline(InlinePayload::new(vec![0xAA; 1024]).expect("in"));
    let p2_payload = RecordPayloadV1::Inline(InlinePayload::new(vec![0xBB; 1024]).expect("in"));
    let (obj_id, _) = alice
        .fabric
        .create_object(
            parent_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: peer_fabric::WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [1; 32],
                initial_content_root: Some(p1_payload.content_root()),
            },
            Some(p1_payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create obj1");
    let (_, _) = alice
        .fabric
        .create_object(
            parent_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: peer_fabric::WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [2; 32],
                initial_content_root: Some(p2_payload.content_root()),
            },
            Some(p2_payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create obj2");

    let recs = alice
        .local
        .domain_records_async(parent_domain)
        .await
        .expect("recs");
    let env1 = DropEnvelopeV1::DomainRecord(recs[0].clone());
    let env2 = DropEnvelopeV1::DomainRecord(recs[1].clone());
    let keys = domain_mailbox(&alice, parent_domain);
    let bucket = keys.mailbox_id;
    let pow = solve_first_write_pow(
        keys.mailbox_id,
        keys.write_vk,
        DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    );
    let env1_size = BlindCipherEnvelopeV1::seal(
        &keys,
        &BlindPayloadV1::DropEnvelope(Box::new(env1.clone())),
        pow,
    )
    .expect("seal env1")
    .to_canonical_bytes()
    .len() as u64;

    // Configure tight custodian quota: fits env1, NEVER fits env1 + env2!
    let tight_quota = DropQuotaPolicy::StrictExplicit {
        max_total_bytes: env1_size + 128,
        max_per_mailbox_bytes: env1_size + 128,
        max_envelope_bytes: 4 * 1024 * 1024,
        pow_difficulty_bits: DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    };
    custodian.fabric.configure_drop_quota(tight_quota);

    // 1. Put env1 with 5_000ms monotonic TTL -> Accepted!
    let d1 = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &keys,
            env1.clone(),
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put 1");
    assert!(matches!(d1, DropPutDecision::Accepted { .. }));
    assert_eq!(custodian.fabric.custodian_stored_count(bucket), 1);
    assert_eq!(
        custodian.fabric.custodian_active_bytes().expect("active"),
        env1_size
    );

    // 2. Put env2 while env1's RetentionPin is active -> MUST return QuotaExceeded and NEVER evict env1!
    let d2 = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &keys,
            env2.clone(),
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put 2");
    assert_eq!(d2, DropPutDecision::QuotaExceeded);
    assert_eq!(custodian.fabric.custodian_stored_count(bucket), 1);

    // 3. Conservative GC + untrusted wall-clock jump MUST NOT delete env1's pinned chunk!
    env.jump_wall_clock_ms(1_700_000_000_000 + 999_999_999_000);
    let gc1 = custodian
        .local
        .step_conservative_gc(1_000)
        .await
        .expect("gc1");
    assert!(
        matches!(gc1, GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable.is_empty()),
        "Active RetentionPin MUST protect env1 chunk from GC, got {gc1:?}"
    );

    // 4. Crash & reboot Custodian -> active RetentionPin survives fail-closed across reboot!
    let custodian_rebooted =
        reboot_drop_node(&hub, &custodian, StorageClass::AlwaysOn, Arc::clone(&env)).await;
    custodian_rebooted.fabric.configure_drop_quota(tight_quota);
    assert_eq!(custodian_rebooted.fabric.custodian_stored_count(bucket), 1);
    let d2_after_reboot = alice
        .fabric
        .drop_put(
            custodian_rebooted.endpoint,
            &keys,
            env2.clone(),
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put 2 after reboot");
    assert_eq!(
        d2_after_reboot,
        DropPutDecision::QuotaExceeded,
        "Active RetentionPin MUST remain protected across custodian crash/restart!"
    );

    // 5. Advance monotonic clock past env1's 5_000ms TTL -> env1 expires!
    //    Now put env2 succeeds (sweeping ONLY expired env1), and L2 GC reclaims env1's chunk!
    env.advance_ms(6_000);
    let d2_after_expiry = alice
        .fabric
        .drop_put(
            custodian_rebooted.endpoint,
            &keys,
            env2,
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put 2 after expiry");
    assert!(matches!(d2_after_expiry, DropPutDecision::Accepted { .. }));
    assert_eq!(custodian_rebooted.fabric.custodian_stored_count(bucket), 1);

    let gc2 = custodian_rebooted
        .local
        .step_conservative_gc(1_000)
        .await
        .expect("gc2");
    assert!(
        matches!(gc2, GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable.len() == 1),
        "Expired Drop chunk MUST be physically reclaimed by L2 conservative GC, got {gc2:?}"
    );
    let _ = obj_id;
}

/// Test 4: Out-of-order `Drop` delivery (`N` depends on `N+1`), ZERO head-of-line blocking,
/// crash/restart durability of `PendingDependency` + cursor,
/// and Custodian `boot_epoch` reset triggering automatic fallback `Sync` (mirroring `DropCursorAndSharedAoi.tla`).
#[tokio::test]
async fn out_of_order_pending_dependency_zero_hol_crash_recovery_and_boot_epoch_gap_sync() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(204, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        30,
        130,
        30,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let bob = boot_drop_node(
        &hub,
        31,
        131,
        31,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        32,
        132,
        32,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &bob, &custodian]).await;

    let parent_domain = AccessDomainId::from_bytes([0xE0; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent domain");
    share_root_domain(&alice, &[&bob, &custodian], parent_domain).await;

    // Private child domain {Alice, Bob}: Custodian is a BLIND parent-domain custodian (zero child keys!).
    let domain = AccessDomainId::from_bytes([0xE1; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: Some(parent_domain),
            initial_members: BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("child domain");
    share_root_domain(&alice, &[&bob], domain).await;

    // Partition Alice <-> Bob so Bob receives records ONLY via Custodian Drop initially!
    hub.set_partition(alice.endpoint, bob.endpoint, true);

    // Create causal chain: rec1 (genesis) -> rec2 (append with parent rec1).
    let root_payload =
        RecordPayloadV1::Inline(InlinePayload::new(b"v1-root".to_vec()).expect("in"));
    let (obj_id, rec1_id) = alice
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: peer_fabric::WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [7; 32],
                initial_content_root: Some(root_payload.content_root()),
            },
            Some(root_payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("rec1");
    let rec2_id = alice
        .fabric
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: obj_id,
            parents: BoundedCanonicalSet::singleton(rec1_id).expect("parents"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"v2-child-depends-on-v1".to_vec()).expect("in"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("rec2");

    let rec1 = alice
        .local
        .get_record_async(domain, rec1_id)
        .await
        .expect("r1")
        .expect("ex")
        .0;
    let rec2 = alice
        .local
        .get_record_async(domain, rec2_id)
        .await
        .expect("r2")
        .expect("ex")
        .0;

    let keys = domain_mailbox(&alice, domain);
    let bucket = keys.mailbox_id;

    // 1. Deliberately upload rec2 FIRST (seq = 1, depends on rec1 which has NOT arrived yet!).
    let p1 = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &keys,
            DropEnvelopeV1::DomainRecord(rec2),
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("put rec2 first");
    assert!(matches!(p1, DropPutDecision::Accepted { seq, .. } if seq.get() == 1));

    // 2. Bob subscribes -> receives seq = 1 (rec2) out of order!
    //    MUST stage rec2 durably in PendingDependency AND advance durable cursor to seq = 1 (ZERO HOL block!).
    let sub1 = bob
        .fabric
        .subscribe_drop(custodian.endpoint, vec![keys.clone()])
        .await
        .expect("bob sub 1");
    yield_until(|| {
        bob.fabric
            .drop_cursor(custodian.endpoint, bucket)
            .is_some_and(|c| c.last_seq() == 1)
    })
    .await;
    sub1.abort();

    assert!(
        bob.local
            .get_record_async(domain, rec2_id)
            .await
            .expect("r2")
            .is_none(),
        "rec2 MUST NOT be admitted before its dependency rec1 (DropCausalOrderPreserved)"
    );
    assert_eq!(
        bob.fabric.pending_drop_dependencies().len(),
        1,
        "rec2 MUST be durably staged in PendingDependency"
    );
    let cursor_before_crash = bob
        .fabric
        .drop_cursor(custodian.endpoint, bucket)
        .expect("cursor");
    assert_eq!(cursor_before_crash.last_seq(), 1);

    // 3. Crash & restart Bob! Both durable cursor (last_seq=1) AND PendingDependency (rec2) MUST survive!
    let bob_restarted = reboot_drop_node(&hub, &bob, StorageClass::Durable, Arc::clone(&env)).await;
    assert_eq!(
        bob_restarted
            .fabric
            .drop_cursor(custodian.endpoint, bucket)
            .expect("recovered cursor")
            .last_seq(),
        1
    );
    assert_eq!(
        bob_restarted.fabric.pending_drop_dependencies().len(),
        1,
        "PendingDependency MUST survive receiver crash/restart"
    );

    // 4. Upload rec1 SECOND (seq = 2); Bob re-subscribes -> receives seq=2, admits rec1,
    //    automatically unblocks & admits staged rec2, clears PendingDependency, cursor -> 2!
    let p2 = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &keys,
            DropEnvelopeV1::DomainRecord(rec1),
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("put rec1 second");
    assert!(matches!(p2, DropPutDecision::Accepted { seq, .. } if seq.get() == 2));

    let sub2 = bob_restarted
        .fabric
        .subscribe_drop(custodian.endpoint, vec![keys.clone()])
        .await
        .expect("bob sub 2");
    yield_until_async(|| async {
        bob_restarted
            .local
            .get_record_async(domain, rec2_id)
            .await
            .ok()
            .flatten()
            .is_some()
    })
    .await;
    sub2.abort();

    assert!(
        bob_restarted
            .local
            .get_record_async(domain, rec1_id)
            .await
            .expect("r1")
            .is_some()
    );
    assert!(
        bob_restarted
            .local
            .get_record_async(domain, rec2_id)
            .await
            .expect("r2")
            .is_some()
    );
    assert!(
        bob_restarted.fabric.pending_drop_dependencies().is_empty(),
        "PendingDependency queue MUST drain cleanly once rec1 arrives"
    );
    let cursor_after = bob_restarted
        .fabric
        .drop_cursor(custodian.endpoint, bucket)
        .expect("cursor2");
    assert_eq!(cursor_after.last_seq(), 2);
    let old_custodian_boot = cursor_after
        .boot_epoch()
        .expect("anchored boot epoch")
        .get();

    // 5. Custodian reboots (`boot_epoch` increments 1 -> 2) while Alice writes rec3 NOT on Custodian!
    //    Unpartition Alice <-> Bob, register bucket -> domain mapping & Alice peer on Bob;
    //    Bob reconnects `subscribe_drop` -> IMMEDIATELY detects boot_epoch change, emits DropGapDetected,
    //    and triggers fallback `Sync` to pull rec3 from Alice!
    let custodian_rebooted =
        reboot_drop_node(&hub, &custodian, StorageClass::AlwaysOn, Arc::clone(&env)).await;
    let new_custodian_boot = custodian_rebooted.local.boot_epoch().expect("boot");
    assert!(new_custodian_boot > old_custodian_boot);

    let rec3_id = alice
        .fabric
        .append_record(peer_fabric::AppendRecordRequest {
            domain,
            object: obj_id,
            parents: BoundedCanonicalSet::singleton(rec2_id).expect("parents"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::new(b"v3-recovered-via-gap-sync".to_vec()).expect("in"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("rec3");

    hub.set_partition(alice.endpoint, bob_restarted.endpoint, false);
    bob_restarted.fabric.add_peer(alice.endpoint);
    bob_restarted
        .fabric
        .register_drop_bucket_domain(bucket, domain);

    let mut bob_events = bob_restarted.fabric.watch();
    let sub3 = bob_restarted
        .fabric
        .subscribe_drop(custodian_rebooted.endpoint, vec![keys])
        .await
        .expect("bob sub after custodian reboot");
    sub3.abort();

    let mut saw_gap_event = false;
    while let Ok(ev) = bob_events.try_recv() {
        if let FabricEvent::DropGapDetected {
            prev_boot_epoch,
            new_boot_epoch,
            ..
        } = ev
        {
            assert_eq!(prev_boot_epoch.map(|e| e.get()), Some(old_custodian_boot));
            assert_eq!(new_boot_epoch.get(), new_custodian_boot);
            saw_gap_event = true;
        }
    }
    assert!(
        saw_gap_event,
        "Must emit DropGapDetected on custodian boot_epoch change"
    );
    assert_eq!(
        bob_restarted
            .fabric
            .drop_cursor(custodian_rebooted.endpoint, bucket)
            .expect("updated cursor")
            .boot_epoch()
            .expect("anchored")
            .get(),
        new_custodian_boot
    );
    assert!(
        bob_restarted
            .local
            .get_record_async(domain, rec3_id)
            .await
            .expect("r3")
            .is_some(),
        "Fallback Sync triggered by custodian boot_epoch mismatch MUST recover rec3!"
    );
}

/// Test 5: Unprivileged `ChildDomainInvite` forgery AND `PhaseSecret` overwrite
/// attacks MUST be blocked deterministically; write-once `PhaseSecret` immutability is preserved.
#[tokio::test]
async fn adversarial_phase_secret_overwrite_and_unprivileged_invite_blocked() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(205, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        40,
        140,
        40,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let bob = boot_drop_node(
        &hub,
        41,
        141,
        41,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let carol = boot_drop_node(
        &hub,
        42,
        142,
        42,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        43,
        143,
        43,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &bob, &carol, &custodian]).await;

    let parent_domain = AccessDomainId::from_bytes([0xF0; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent");
    share_root_domain(&alice, &[&bob, &carol, &custodian], parent_domain).await;

    // Alice creates private child domain {Alice: Owner, Carol: Editor}; Bob is NOT in child_domain!
    let child_domain = AccessDomainId::from_bytes([0xF1; 32]);
    let child_handle = alice
        .os
        .create_child_domain(
            parent_domain,
            child_domain,
            "Restricted",
            "/restricted",
            BTreeMap::from([(carol.user.user_id(), GrantableRole::Editor)]),
            [0x41; 32],
        )
        .await
        .expect("child");
    let child_state = alice
        .local
        .domain_state(child_domain)
        .expect("st")
        .expect("ex");
    let genuine_head = child_state.head();
    let genuine_secret = alice
        .local
        .domain_phase_secret(child_domain, genuine_head)
        .expect("sec")
        .expect("ex");

    // Attack 1a: Bob (member of parent_domain, NOT a Manager/Owner of child_domain) sends Carol
    // a poisoned ChildDomainInvite with genuine control records + bogus phase secret!
    let forged_invite = UserDropPayloadV1::ChildDomainInvite {
        child_domain,
        parent_domain,
        domain_controls: child_state
            .control_records_topo()
            .into_iter()
            .cloned()
            .collect(),
        phase_secrets: BTreeMap::from([(genuine_head, PhaseSecret::from_bytes([0xEE; 32]))]),
        root_object: Some(child_handle.root_dir),
    };
    let bob_put = bob
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &forged_invite,
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("bob put");
    assert!(matches!(bob_put, DropPutDecision::Accepted { seq, .. } if seq.get() == 1));

    let carol_user_keys = user_mailbox(&carol, parent_domain, carol.user.user_id());
    let carol_user_bucket = carol_user_keys.mailbox_id;
    let sub = carol
        .fabric
        .subscribe_drop(custodian.endpoint, vec![carol_user_keys])
        .await
        .expect("carol sub");
    yield_until(|| {
        carol
            .fabric
            .drop_cursor(custodian.endpoint, carol_user_bucket)
            .is_some_and(|c| c.last_seq() == 1)
    })
    .await;

    assert!(
        carol
            .local
            .domain_state(child_domain)
            .expect("dom")
            .is_none(),
        "Unprivileged parent member Bob MUST NOT onboard or poison Carol's child_domain!"
    );
    assert!(
        carol
            .local
            .domain_phase_secret(child_domain, genuine_head)
            .expect("sec")
            .is_none(),
        "Poisoned PhaseSecret from unprivileged uploader MUST NOT be registered!"
    );

    // Legitimate onboarding from Alice (Owner of child_domain) succeeds!
    let mut genuine_secrets = BTreeMap::new();
    for dc in child_state.control_records_topo() {
        let cid = dc.control_id();
        if let Some(sec) = alice
            .local
            .domain_phase_secret(child_domain, cid)
            .expect("s")
        {
            genuine_secrets.insert(cid, sec);
        }
    }
    let genuine_invite = UserDropPayloadV1::ChildDomainInvite {
        child_domain,
        parent_domain,
        domain_controls: child_state
            .control_records_topo()
            .into_iter()
            .cloned()
            .collect(),
        phase_secrets: genuine_secrets,
        root_object: Some(child_handle.root_dir),
    };
    let alice_put = alice
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &genuine_invite,
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("alice invite");
    assert!(matches!(
        alice_put,
        DropPutDecision::Accepted { seq, .. } if seq.get() == 2
    ));

    yield_until(|| {
        carol
            .local
            .domain_state(child_domain)
            .ok()
            .flatten()
            .is_some()
    })
    .await;

    // Attack 1b: Even Alice (Manager/Owner) CANNOT overwrite an already-registered PhaseSecret!
    let overwrite_invite = UserDropPayloadV1::ChildDomainInvite {
        child_domain,
        parent_domain,
        domain_controls: child_state
            .control_records_topo()
            .into_iter()
            .cloned()
            .collect(),
        phase_secrets: BTreeMap::from([(genuine_head, PhaseSecret::from_bytes([0x99; 32]))]),
        root_object: Some(child_handle.root_dir),
    };
    let overwrite_put = alice
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &overwrite_invite,
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("overwrite put");
    assert!(matches!(
        overwrite_put,
        DropPutDecision::Accepted { seq, .. } if seq.get() == 3
    ));
    yield_until(|| {
        carol
            .fabric
            .drop_cursor(custodian.endpoint, carol_user_bucket)
            .is_some_and(|c| c.last_seq() == 3)
    })
    .await;
    sub.abort();

    let carol_sec = carol
        .local
        .domain_phase_secret(child_domain, genuine_head)
        .expect("sec")
        .expect("must still exist");
    assert_eq!(
        carol_sec.expose_secret(),
        genuine_secret.expose_secret(),
        "Write-once PhaseSecret MUST NOT be overwritten by conflicting invite!"
    );
}

/// Test 6: TTL truncation attack blocked (`upsert_retention_pin` monotonic),
/// duplicate renewal under tight quota deduplicates without double-counting, and `Ephemeral`
/// custodian self-rejects `Drop(Put)`.
#[tokio::test]
async fn adversarial_ttl_truncation_renewal_dedup_and_ephemeral_self_reject() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(206, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        50,
        150,
        50,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        51,
        151,
        51,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let ephemeral_peer = boot_drop_node(
        &hub,
        52,
        152,
        52,
        StorageClass::Ephemeral,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &custodian, &ephemeral_peer]).await;

    let parent_domain = AccessDomainId::from_bytes([0xF2; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (custodian.user.user_id(), GrantableRole::Viewer),
                (ephemeral_peer.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent");
    share_root_domain(&alice, &[&custodian, &ephemeral_peer], parent_domain).await;

    let p1 = RecordPayloadV1::Inline(InlinePayload::new(vec![0x11; 512]).expect("in"));
    let p2 = RecordPayloadV1::Inline(InlinePayload::new(vec![0x22; 512]).expect("in"));
    for (nonce, payload) in [([1u8; 32], p1), ([2u8; 32], p2)] {
        alice
            .fabric
            .create_object(
                parent_domain,
                ObjectGenesisV1 {
                    type_id: TypeId::new("core.file@1").expect("tid"),
                    write_policy: peer_fabric::WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    dag_policy: DagPolicy::mergeable(16).expect("dp"),
                    flags: ObjectFlags::NONE,
                    creator_user: alice.user.user_id(),
                    creation_nonce: nonce,
                    initial_content_root: Some(payload.content_root()),
                },
                Some(payload),
                BoundedCanonicalSet::empty(),
            )
            .await
            .expect("create obj");
    }
    let recs = alice
        .local
        .domain_records_async(parent_domain)
        .await
        .expect("recs");
    let env1 = DropEnvelopeV1::DomainRecord(recs[0].clone());
    let env2 = DropEnvelopeV1::DomainRecord(recs[1].clone());
    let keys = domain_mailbox(&alice, parent_domain);
    let bucket = keys.mailbox_id;
    let pow = solve_first_write_pow(
        keys.mailbox_id,
        keys.write_vk,
        DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    );
    let env1_size = BlindCipherEnvelopeV1::seal(
        &keys,
        &BlindPayloadV1::DropEnvelope(Box::new(env1.clone())),
        pow,
    )
    .expect("seal env1")
    .to_canonical_bytes()
    .len() as u64;

    // Ephemeral peer MUST self-reject Drop(Put)!
    let eph_dec = alice
        .fabric
        .drop_put(
            ephemeral_peer.endpoint,
            &keys,
            env1.clone(),
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("eph put");
    assert_eq!(eph_dec, DropPutDecision::Rejected);

    // Tight quota fits ONLY env1 (not 2x env1!).
    custodian
        .fabric
        .configure_drop_quota(DropQuotaPolicy::StrictExplicit {
            max_total_bytes: env1_size + 64,
            max_per_mailbox_bytes: env1_size + 64,
            max_envelope_bytes: 4 * 1024 * 1024,
            pow_difficulty_bits: DEFAULT_BLIND_POW_DIFFICULTY_BITS,
        });

    // 1. Initial upload with 60s TTL -> seq 1.
    let d1 = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &keys,
            env1.clone(),
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("put 1");
    assert!(matches!(d1, DropPutDecision::Accepted { seq, .. } if seq.get() == 1));

    // 2. Attack: duplicate upload with ttl_ms = 1 MUST NOT truncate the 60s RetentionPin!
    let d_trunc = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &keys,
            env1.clone(),
            DropTtlMs::new(1).expect("ttl"),
        )
        .await
        .expect("put trunc");
    match d_trunc {
        DropPutDecision::Accepted { seq, ack, .. } => {
            assert_eq!(
                seq.get(),
                1,
                "Duplicate upload must deduplicate to existing seq"
            );
            assert!(
                ack.ttl_ms().get() >= 59_000,
                "Monotonic TTL must NOT shrink, got {}",
                ack.ttl_ms().get()
            );
        }
        other => panic!("expected deduplicated Accepted, got {other:?}"),
    }
    env.advance_ms(2_000);
    assert_eq!(custodian.fabric.custodian_stored_count(bucket), 1);
    assert_eq!(
        alice
            .fabric
            .drop_put(
                custodian.endpoint,
                &keys,
                env2.clone(),
                DropTtlMs::new(5_000).expect("ttl")
            )
            .await
            .expect("put env2"),
        DropPutDecision::QuotaExceeded,
        "env1 pin MUST remain active after attempted ttl_ms=1 truncation!"
    );

    // 3. Renewal at t = 50s with ttl_ms = 60s under tight quota MUST succeed without double-counting!
    env.advance_ms(48_000); // total 50s elapsed
    let d_renew = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &keys,
            env1,
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("renew");
    assert!(matches!(d_renew, DropPutDecision::Accepted { seq, .. } if seq.get() == 1));
    assert_eq!(custodian.fabric.custodian_stored_count(bucket), 1);
    assert_eq!(
        custodian.fabric.custodian_active_bytes().expect("bytes"),
        env1_size
    );

    // Advance another 20s (total 70s > original 60s, but < renewed 50+60=110s) -> STILL pinned!
    env.advance_ms(20_000);
    assert_eq!(
        alice
            .fabric
            .drop_put(
                custodian.endpoint,
                &keys,
                env2,
                DropTtlMs::new(5_000).expect("ttl")
            )
            .await
            .expect("put env2 during renewed window"),
        DropPutDecision::QuotaExceeded
    );
}

/// Test 7: Out-of-order `PhaseSecretUpdate` (arriving BEFORE `ChildDomainInvite`)
/// is durably staged in `PendingDependency`, survives receiver crash/restart, and drains cleanly
/// once `ChildDomainInvite` arrives.
#[tokio::test]
async fn adversarial_out_of_order_phase_secret_update_pending_recovery() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(207, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        60,
        160,
        60,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let carol = boot_drop_node(
        &hub,
        61,
        161,
        61,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        62,
        162,
        62,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &carol, &custodian]).await;

    let parent_domain = AccessDomainId::from_bytes([0xF3; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (carol.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent");
    share_root_domain(&alice, &[&carol, &custodian], parent_domain).await;

    // Partition Alice <-> Carol; Alice creates private child domain + rotates its phase secret.
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    let child_domain = AccessDomainId::from_bytes([0xF4; 32]);
    let child_handle = alice
        .os
        .create_child_domain(
            parent_domain,
            child_domain,
            "Deferred Rotation",
            "/deferred",
            BTreeMap::from([(carol.user.user_id(), GrantableRole::Viewer)]),
            [0x61; 32],
        )
        .await
        .expect("child");
    let pre_rotate_state = alice
        .local
        .domain_state(child_domain)
        .expect("st")
        .expect("ex");
    let mut pre_rotate_secrets = BTreeMap::new();
    for dc in pre_rotate_state.control_records_topo() {
        let cid = dc.control_id();
        if let Some(sec) = alice
            .local
            .domain_phase_secret(child_domain, cid)
            .expect("s")
        {
            pre_rotate_secrets.insert(cid, sec);
        }
    }

    let rotated_head = alice
        .fabric
        .apply_domain_control(child_domain, DomainControlOp::RotatePhase)
        .await
        .expect("rotate child phase");
    let rotated_dc = alice
        .local
        .domain_control_records(child_domain)
        .expect("dcs")
        .into_iter()
        .find(|dc| dc.control_id() == rotated_head)
        .expect("rotated dc");
    let rotated_secret = alice
        .local
        .domain_phase_secret(child_domain, rotated_head)
        .expect("rotated sec")
        .expect("rotated secret exists");

    // 1. Deliberately deliver PhaseSecretUpdate FIRST (seq=1) BEFORE ChildDomainInvite!
    let update_put = alice
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &UserDropPayloadV1::PhaseSecretUpdate {
                domain: child_domain,
                domain_controls: vec![rotated_dc],
                phase_secrets: BTreeMap::from([(rotated_head, rotated_secret.clone())]),
            },
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("phase secret update put");
    assert!(matches!(update_put, DropPutDecision::Accepted { seq, .. } if seq.get() == 1));

    let carol_user_keys = user_mailbox(&carol, parent_domain, carol.user.user_id());
    let carol_user_bucket = carol_user_keys.mailbox_id;
    let sub1 = carol
        .fabric
        .subscribe_drop(custodian.endpoint, vec![carol_user_keys.clone()])
        .await
        .expect("carol sub1");
    yield_until(|| {
        carol
            .fabric
            .drop_cursor(custodian.endpoint, carol_user_bucket)
            .is_some_and(|c| c.last_seq() == 1)
    })
    .await;
    sub1.abort();

    assert!(
        carol
            .local
            .domain_state(child_domain)
            .expect("dom")
            .is_none(),
        "child_domain MUST NOT be created from out-of-order PhaseSecretUpdate alone"
    );
    assert_eq!(
        carol.fabric.pending_drop_dependencies().len(),
        1,
        "Out-of-order PhaseSecretUpdate MUST be durably staged (not dropped!)"
    );

    // 2. Crash & reboot Carol -> staged PhaseSecretUpdate survives!
    let carol_rebooted =
        reboot_drop_node(&hub, &carol, StorageClass::Durable, Arc::clone(&env)).await;
    assert_eq!(carol_rebooted.fabric.pending_drop_dependencies().len(), 1);

    // 3. Deliver ChildDomainInvite SECOND (seq=2) -> onboards child_domain AND drains PhaseSecretUpdate!
    let inv_put = alice
        .fabric
        .send_user_drop_hpke(
            custodian.endpoint,
            parent_domain,
            carol.user.user_id(),
            &UserDropPayloadV1::ChildDomainInvite {
                child_domain,
                parent_domain,
                domain_controls: pre_rotate_state
                    .control_records_topo()
                    .into_iter()
                    .cloned()
                    .collect(),
                phase_secrets: pre_rotate_secrets,
                root_object: Some(child_handle.root_dir),
            },
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("invite put");
    assert!(matches!(inv_put, DropPutDecision::Accepted { seq, .. } if seq.get() == 2));

    let sub2 = carol_rebooted
        .fabric
        .subscribe_drop(custodian.endpoint, vec![carol_user_keys])
        .await
        .expect("carol sub2");
    yield_until(|| {
        carol_rebooted
            .local
            .domain_phase_secret(child_domain, rotated_head)
            .ok()
            .flatten()
            .is_some()
    })
    .await;
    sub2.abort();

    assert!(
        carol_rebooted.fabric.pending_drop_dependencies().is_empty(),
        "Staged PhaseSecretUpdate MUST drain cleanly once ChildDomainInvite arrives"
    );
    assert_eq!(
        carol_rebooted
            .local
            .domain_state(child_domain)
            .expect("dom")
            .expect("ex")
            .head(),
        rotated_head,
        "Drained PhaseSecretUpdate must advance child_domain head to rotated phase"
    );
    assert_eq!(
        carol_rebooted
            .local
            .domain_phase_secret(child_domain, rotated_head)
            .expect("sec")
            .expect("rotated secret registered")
            .expose_secret(),
        rotated_secret.expose_secret(),
        "Drained PhaseSecretUpdate must register the rotated PhaseSecret"
    );
}

/// Test 8: Disjoint-AOI recipient Sync NEVER falsely marks `RecipientDelivered`,
/// and sender crash/reboot while `CustodianCovered` (even before TTL) fails CLOSED to
/// `DeliveryWindowExpired`.
#[tokio::test]
async fn adversarial_disjoint_aoi_sync_and_sender_reboot_fail_closed() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(208, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        70,
        170,
        70,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let carol = boot_drop_node(
        &hub,
        71,
        171,
        71,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        72,
        172,
        72,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &carol, &custodian]).await;

    let parent_domain = AccessDomainId::from_bytes([0xF5; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (carol.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent");
    share_root_domain(&alice, &[&carol, &custodian], parent_domain).await;

    let domain = AccessDomainId::from_bytes([0xF6; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: Some(parent_domain),
            initial_members: BTreeMap::from([(carol.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("child");
    share_root_domain(&alice, &[&carol], domain).await;

    let pa = RecordPayloadV1::Inline(InlinePayload::new(b"object-a".to_vec()).expect("in"));
    let pb = RecordPayloadV1::Inline(InlinePayload::new(b"object-b".to_vec()).expect("in"));
    let (obj_a, rec_a_id) = alice
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: peer_fabric::WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [11; 32],
                initial_content_root: Some(pa.content_root()),
            },
            Some(pa),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("obj_a");
    let (obj_b, _) = alice
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: peer_fabric::WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [12; 32],
                initial_content_root: Some(pb.content_root()),
            },
            Some(pb),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("obj_b");

    let rec_a = alice
        .local
        .get_record_async(domain, rec_a_id)
        .await
        .expect("ra")
        .expect("ex")
        .0;
    let keys = domain_mailbox(&alice, domain);
    let bucket = keys.mailbox_id;
    let mut recips = BTreeSet::new();
    recips.insert(carol.user.user_id());
    alice
        .fabric
        .register_offline_obligation(
            rec_a_id,
            domain,
            parent_domain,
            bucket,
            Some(obj_a),
            recips,
            NonZeroU8::new(1).expect("nz"),
        )
        .await
        .expect("reg obl");

    // 1. Carol restricts her AOI strictly to `obj_b` (disjoint from `obj_a`!).
    carol
        .fabric
        .set_area_of_interest(peer_fabric::AreaOfInterest {
            domain,
            scope: ObjectScope::Subset(CanonicalSet::singleton(obj_b)),
        })
        .await
        .expect("carol aoi");
    alice
        .fabric
        .sync_with_peer(carol.endpoint, domain)
        .await
        .expect("disjoint aoi sync");
    assert!(
        matches!(
            alice
                .fabric
                .offline_obligation(rec_a_id)
                .expect("obl")
                .state,
            OfflineDeliveryState::Pending { .. }
        ),
        "Disjoint-AOI Sync that did NOT cover obj_a MUST NOT mark RecipientDelivered!"
    );

    // 2. Fulfill via custodian with 60s TTL -> CustodianCovered.
    let st = alice
        .fabric
        .fulfill_offline_obligation_via_drop(
            rec_a_id,
            &keys,
            DropEnvelopeV1::DomainRecord(rec_a),
            DropTtlMs::new(60_000).expect("ttl"),
            &[custodian.endpoint],
        )
        .await
        .expect("fulfill");
    assert!(matches!(st, OfflineDeliveryState::CustodianCovered { .. }));

    // 3. Sender Alice crashes & reboots (monotonic clock only advanced 100ms, well below 60s!).
    //    Because power-off duration is unknown across boot_epoch, sender MUST fail closed on boot
    //    to DeliveryWindowExpired instead of falsely claiming CustodianCovered!
    env.advance_ms(100);
    let alice_rebooted =
        reboot_drop_node(&hub, &alice, StorageClass::Durable, Arc::clone(&env)).await;
    assert!(
        matches!(
            alice_rebooted
                .fabric
                .offline_obligation(rec_a_id)
                .expect("obl")
                .state,
            OfflineDeliveryState::DeliveryWindowExpired { .. }
        ),
        "Sender reboot across boot_epoch MUST fail closed immediately on boot to DeliveryWindowExpired!"
    );
    let _ = alice_rebooted
        .fabric
        .refresh_offline_obligations()
        .await
        .expect("refresh after sender reboot");
    assert!(
        matches!(
            alice_rebooted
                .fabric
                .offline_obligation(rec_a_id)
                .expect("obl")
                .state,
            OfflineDeliveryState::DeliveryWindowExpired { .. }
        ),
        "DeliveryWindowExpired MUST remain expired until explicitly renewed!"
    );
}

/// Test 9: Bucket isolation, cross-bucket rejection, live post-revocation cutoff, and TTL expiry:
/// - Cross-user `drop-user` subscribe rejected (`Unauthorized`).
/// - Cross-bucket envelope type injection rejected (`Rejected`).
/// - Live post-revocation push cutoff on active `Drop(Subscribe)` stream.
/// - Expired `RetentionPin` released atomically & does NOT resurrect across custodian reboot.
/// - Emptied-after-expiry bucket triggers `DropGapDetected`.
#[tokio::test]
async fn adversarial_isolation_revocation_pin_release_and_emptied_gap() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(209, 1_700_000_000_000));

    let alice = boot_drop_node(
        &hub,
        80,
        180,
        80,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let bob = boot_drop_node(
        &hub,
        81,
        181,
        81,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let carol = boot_drop_node(
        &hub,
        82,
        182,
        82,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        83,
        183,
        83,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &bob, &carol, &custodian]).await;

    let parent_domain = AccessDomainId::from_bytes([0xF7; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (carol.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent");
    share_root_domain(&alice, &[&bob, &carol, &custodian], parent_domain).await;

    let carol_user_keys = user_mailbox(&carol, parent_domain, carol.user.user_id());
    let dom_keys = domain_mailbox(&alice, parent_domain);
    let dom_bucket = dom_keys.mailbox_id;

    // 1. Forged `read_sk` targeting Carol's mailbox MUST fail with Unauthorized!
    let mut forged_carol_keys = derive_user_blind_mailbox(
        parent_domain,
        &PhaseSecret::from_bytes([0xEE; 32]),
        carol.user.user_id(),
    );
    forged_carol_keys.mailbox_id = carol_user_keys.mailbox_id;
    let spy_res = bob
        .fabric
        .subscribe_drop(custodian.endpoint, vec![forged_carol_keys])
        .await;
    assert!(
        matches!(spy_res, Err(peer_fabric::FabricError::Unauthorized)),
        "Forged read_sk subscribe targeting another mailbox MUST fail with Unauthorized!"
    );

    // 2. Forged envelope binding (mismatched mailbox_id vs write_vk/read_vk) MUST be Rejected!
    let p1 =
        RecordPayloadV1::Inline(InlinePayload::new(b"cross-bucket-probe".to_vec()).expect("in"));
    let (obj_id, rec1_id) = alice
        .fabric
        .create_object(
            parent_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: peer_fabric::WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("dp"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [21; 32],
                initial_content_root: Some(p1.content_root()),
            },
            Some(p1),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("obj");
    let rec1 = alice
        .local
        .get_record_async(parent_domain, rec1_id)
        .await
        .expect("r1")
        .expect("ex")
        .0;
    let mut mismatched_put_env = BlindCipherEnvelopeV1::seal(
        &dom_keys,
        &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainRecord(rec1.clone()))),
        0,
    )
    .expect("seal");
    mismatched_put_env.mailbox_id = carol_user_keys.mailbox_id;
    let (cross_put, _) = alice
        .fabric
        .drop_put_raw_blind(
            custodian.endpoint,
            mismatched_put_env,
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("cross put");
    assert_eq!(cross_put, DropPutDecision::Rejected);

    // 3. Cryptographic post-revocation cutoff via mandatory phase rotation!
    // Carol holds an open Drop(Subscribe) stream on the pre-revocation `dom_keys`.
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    let carol_sub = carol
        .fabric
        .subscribe_drop(custodian.endpoint, vec![dom_keys.clone()])
        .await
        .expect("carol sub");
    // Alice revokes Carol from parent_domain (mandatory phase rotation generates a brand-new PhaseSecret).
    let rev_head = alice
        .fabric
        .apply_domain_control(
            parent_domain,
            DomainControlOp::RemoveMember {
                user: carol.user.user_id(),
            },
        )
        .await
        .expect("revoke carol");
    let rev_dc = alice
        .local
        .domain_control_records(parent_domain)
        .expect("dcs")
        .last()
        .expect("last")
        .clone();
    // Bob (remaining member) receives the rotated control record & phase secret; Carol does NOT!
    bob.local
        .apply_domain_control(rev_dc)
        .await
        .expect("bob apply revoke");
    let rev_sec = alice
        .local
        .domain_phase_secret(parent_domain, rev_head)
        .expect("sec")
        .expect("rotated secret");
    bob.local
        .register_phase_secret(parent_domain, rev_head, rev_sec)
        .await
        .expect("bob reg sec");
    let rotated_dom_keys = domain_mailbox(&alice, parent_domain);
    assert_ne!(rotated_dom_keys.mailbox_id, dom_bucket);

    // Alice uploads rec1 to the post-revocation `rotated_dom_keys` with short TTL (5_000ms) ->
    // Carol (still on old `dom_keys`) MUST NOT receive it, and cannot subscribe to `rotated_dom_keys`!
    let put_after_rev = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &rotated_dom_keys,
            DropEnvelopeV1::DomainRecord(rec1),
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put after rev");
    assert!(matches!(
        put_after_rev,
        DropPutDecision::Accepted { seq, .. } if seq.get() == 1
    ));
    for _ in 0..30 {
        tokio::task::yield_now().await;
    }
    assert!(
        carol
            .fabric
            .drop_cursor(custodian.endpoint, dom_bucket)
            .is_none_or(|c| c.last_seq() == 0),
        "Revoked member Carol MUST NOT receive live pushes after revocation!"
    );
    carol_sub.abort();

    // Advance monotonic clock past 5_000ms TTL so seq=1 expires,
    // sweep via Bob subscribe (emptied bucket -> min_available_seq == 0, latest_seq == 1 -> DropGapDetected!),
    // AND verify expired RetentionPin does NOT resurrect across custodian reboot!
    env.advance_ms(6_000);
    let mut bob_events = bob.fabric.watch();
    let bob_sub = bob
        .fabric
        .subscribe_drop(custodian.endpoint, vec![rotated_dom_keys])
        .await
        .expect("bob sub after expiry");
    bob_sub.abort();

    let mut saw_emptied_gap = false;
    while let Ok(ev) = bob_events.try_recv() {
        if let FabricEvent::DropGapDetected {
            expected_seq,
            observed_seq,
            ..
        } = ev
        {
            assert_eq!(expected_seq.get(), 1);
            assert_eq!(observed_seq, 1);
            saw_emptied_gap = true;
        }
    }
    assert!(
        saw_emptied_gap,
        "Emptied-after-expiry bucket (min_available_seq=0, latest_seq=1 > last_seq=0) MUST emit DropGapDetected!"
    );

    // Reboot Custodian: expired RetentionPin MUST NOT resurrect; GC reclaims the expired chunk!
    let custodian_rebooted =
        reboot_drop_node(&hub, &custodian, StorageClass::AlwaysOn, Arc::clone(&env)).await;
    let gc = custodian_rebooted
        .local
        .step_conservative_gc(1_000)
        .await
        .expect("gc after reboot");
    assert!(
        matches!(gc, GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable.len() == 1),
        "Expired RetentionPin MUST NOT resurrect after custodian reboot; expected 1 reclaimed chunk, got {gc:?}"
    );
    let _ = obj_id;
}

#[tokio::test]
async fn drop_maintenance_tick_discovers_private_child_custodian_and_delivers_offline_update() {
    use space_fs::FsBackend;

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(88, 1_760_000_000_000));
    let alice = boot_drop_node(
        &hub,
        81,
        181,
        81,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let carol = boot_drop_node(
        &hub,
        82,
        182,
        82,
        StorageClass::Durable,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    let custodian = boot_drop_node(
        &hub,
        83,
        183,
        83,
        StorageClass::AlwaysOn,
        InMemoryRawStore::new(),
        Arc::clone(&env),
    )
    .await;
    exchange_all_user_controls(&[&alice, &carol, &custodian]).await;

    let parent_domain = AccessDomainId::from_bytes([0xD8; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: parent_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (carol.user.user_id(), GrantableRole::Editor),
                (custodian.user.user_id(), GrantableRole::Viewer),
            ]),
        })
        .await
        .expect("parent domain");
    share_root_domain(&alice, &[&carol, &custodian], parent_domain).await;

    let child_domain = AccessDomainId::from_bytes([0xD9; 32]);
    alice
        .os
        .create_child_domain(
            parent_domain,
            child_domain,
            "Private Hosting Test",
            "/priv",
            BTreeMap::from([(carol.user.user_id(), GrantableRole::Editor)]),
            [0x88; 32],
        )
        .await
        .expect("create private child");
    share_root_domain(&alice, &[&carol], child_domain).await;

    // Keep Alice & Carol strictly client-only (`Off`) so only Custodian serves the public DHT,
    // while Carol IS present in Alice's private `peer_caps` via `sync_with_peer`.
    alice
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    carol
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let _ = alice
        .fabric
        .sync_with_peer(carol.endpoint, parent_domain)
        .await;
    let _ = alice
        .fabric
        .dht_ping_peer(custodian.endpoint)
        .await
        .expect("alice dht ping custodian");
    let _ = carol
        .fabric
        .dht_ping_peer(custodian.endpoint)
        .await
        .expect("carol dht ping custodian");

    let child_keys = domain_mailbox(&alice, child_domain);
    let child_bucket = child_keys.mailbox_id;

    // Custodian is NOT in child_domain audience, yet MUST be discovered via Blind Kademlia DHT,
    // and private `peer_caps` (Carol) MUST NOT leak into public custodian discovery!
    let discovered = alice
        .fabric
        .discover_blind_drop_custodians_async(child_bucket, 2)
        .await;
    assert_eq!(discovered, vec![custodian.endpoint]);

    // Carol goes offline from Alice; Alice writes to private child and drops the blind record to Custodian.
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    alice
        .os
        .namespace()
        .write(
            &FsPath::parse("/priv/offline.txt").unwrap(),
            b"auto-delivered",
        )
        .await
        .expect("write private file");

    let recs = alice
        .local
        .domain_records_async(child_domain)
        .await
        .expect("export records");
    for rec in recs {
        let decision = alice
            .fabric
            .drop_put(
                discovered[0],
                &child_keys,
                DropEnvelopeV1::DomainRecord(rec),
                DropTtlMs::clamped(60_000).expect("ttl"),
            )
            .await
            .expect("drop put");
        assert!(matches!(decision, DropPutDecision::Accepted { .. }));
    }

    // Carol runs a single maintenance tick -> auto-subscribes to discovered Custodian & receives private file!
    carol.fabric.run_drop_maintenance_tick().await;
    let carol_facade: Arc<dyn FabricDataPlane> =
        Arc::clone(&carol.fabric) as Arc<dyn FabricDataPlane>;
    let mut delivered = false;
    for _ in 0..40 {
        let backend =
            space_os::fs::SpaceFsBackend::for_domain(Arc::clone(&carol_facade), child_domain);
        if let Ok(bytes) = backend.read(&FsPath::parse("/offline.txt").unwrap()).await
            && bytes == b"auto-delivered"
        {
            delivered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        delivered,
        "Carol's Drop maintenance loop must auto-discover Custodian and receive private child updates"
    );

    // Verify error code propagation for DiskFull / QuotaExceeded / IndeterminateCommit.
    use space_os::runtime_services::error::{ClientErrorCode, map_node_error_code};
    assert_eq!(
        map_node_error_code(&node_substrate::NodeError::Hal(
            node_substrate::HalError::DiskFull("enospc".into())
        )),
        ClientErrorCode::DiskFull
    );
    assert_eq!(
        map_node_error_code(&node_substrate::NodeError::QuotaExceeded),
        ClientErrorCode::QuotaExceeded
    );
    assert_eq!(
        map_node_error_code(&node_substrate::NodeError::IndeterminateCommit("io".into())),
        ClientErrorCode::IndeterminateCommit
    );
}
