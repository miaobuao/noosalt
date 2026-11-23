use std::collections::BTreeMap;

use peer_workflows::{
    ControlEvidence, ControlEvidenceKey, ReplicaDomainControlRoundInput, ReplicaDomainControlStep,
    ReplicaUserControlStep, ResourceSession,
};
use protocol_crypto::{CryptoError, DomainIndexKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::seal::{HistorySeal, HistorySealIndex};
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, DomainRecovery};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::replication::{ReplicaDomainControlResponse, ReplicaDomainUserControlResponse};
use replica_kernel::{
    Appointment, ControlRecord, ControlStatus, ControlTransition, DeviceRef, Request,
    SignedRequest, Subject,
};

use super::*;

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
fn sign_domain_control(
    domain: AccessDomainId,
    predecessor: DomainControlId,
    term: u64,
    requester: &Actor,
    requester_control: UserControlId,
    host: &Actor,
    host_control: UserControlId,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: HistorySeal,
    nonce_byte: u8,
) -> ControlRecord<DomainProposal> {
    let request = Request {
        scope: ControlScope::Domain(domain),
        predecessor,
        term,
        requester: DeviceRef {
            subject: requester.subject,
            control: requester_control,
        },
        nonce: IntentNonce::from_bytes([nonce_byte; 32]),
        action: DomainProposal { change, seal },
    };
    ControlRecord::sign(
        SignedRequest::sign(request, &requester.device).unwrap(),
        DeviceRef {
            subject: host.subject,
            control: host_control,
        },
        manager,
    )
    .unwrap()
}

fn domain_response(
    source: &ResourceSession<impl Repository>,
    domain: AccessDomainId,
    id: DomainControlId,
) -> ReplicaDomainControlResponse {
    match source
        .local_control_evidence(ControlEvidenceKey::Domain(domain, id))
        .unwrap()
    {
        Some(ControlEvidence::DomainGenesis(g)) => ReplicaDomainControlResponse::Genesis(g),
        Some(ControlEvidence::DomainControl(c)) => ReplicaDomainControlResponse::Control(c),
        Some(ControlEvidence::DomainRecovery(r)) => ReplicaDomainControlResponse::Recovery(r),
        None => ReplicaDomainControlResponse::Unavailable,
        other => panic!("unexpected evidence for {id:?}: {other:?}"),
    }
}

fn participant_user_response(
    source: &ResourceSession<impl Repository>,
    user: UserId,
    id: UserControlId,
) -> ReplicaDomainUserControlResponse {
    match source
        .local_control_evidence(ControlEvidenceKey::User(user, id))
        .unwrap()
    {
        Some(ControlEvidence::UserGenesis(g)) => ReplicaDomainUserControlResponse::Genesis(g),
        Some(ControlEvidence::UserControl(c)) => ReplicaDomainUserControlResponse::Control(c),
        Some(ControlEvidence::UserRecovery(r)) => ReplicaDomainUserControlResponse::Recovery(r),
        None => ReplicaDomainUserControlResponse::Unavailable,
        other => panic!("unexpected user evidence for {id:?}: {other:?}"),
    }
}

fn sync_participant_from_source<R: Repository>(
    receiver: &mut ResourceSession<R>,
    link: &Link,
    source: &ResourceSession<impl Repository>,
    domain: AccessDomainId,
    user: UserId,
    seed: UserControlId,
    mut entropy_seed: u8,
) {
    let mut user_round = receiver
        .begin_domain_user_control_round(
            &link.1,
            &link.0,
            domain,
            user,
            &CanonicalSet::new(vec![seed]),
        )
        .unwrap();
    loop {
        entropy_seed = entropy_seed.wrapping_add(1);
        match receiver
            .advance_domain_user_control(
                &mut user_round,
                &link.1,
                &link.0,
                domain,
                &mut Entropy(entropy_seed),
            )
            .unwrap()
        {
            ReplicaUserControlStep::Fetch(id) => {
                let resp = participant_user_response(source, user, id);
                let _input = receiver
                    .supply_domain_user_control(&mut user_round, &link.1, &link.0, domain, id, resp)
                    .unwrap();
            }
            ReplicaUserControlStep::Retained(_) => {}
            ReplicaUserControlStep::Complete => break,
        }
    }
}

fn init_session_users<R: Repository>(
    repository: R,
    users: &[&Actor],
    seed: u8,
) -> ResourceSession<R> {
    let mut entropy = Entropy(seed);
    let mut session =
        ResourceSession::create(repository, STORE, store_key(), &mut entropy).unwrap();
    for actor in users {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut entropy,
            )
            .unwrap();
    }
    session
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bootstrap_round_handles_third_party_dependencies_all_change_variants_and_preserves_session() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);

    // Sender knows Alice, Bob, and Carol; receiver initially knows only Alice & Bob.
    let mut source = init_session_users(TestRepository::default(), &[&alice, &bob, &carol], 0x10);
    let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x77; 32]);
    let mgr_0 =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x20)).unwrap();
    let dom_gen = DomainGenesis::sign(
        DOMAIN,
        alice.reference(source.kernel().unwrap()),
        Appointment::new(0, alice.subject, &mgr_0).unwrap(),
        alice.reference(source.kernel().unwrap()),
        index_key.commitment(),
        IntentNonce::from_bytes([1; 32]),
        &alice.device,
    )
    .unwrap();
    let dom_gen_id = dom_gen.id();
    source
        .apply_control(
            ControlTransition::CreateDomain(Box::new(dom_gen.clone())),
            &mut Entropy(0x21),
        )
        .unwrap();

    // Rotate secret at phase 1 (initially only Alice), then add Carol (Manager), rotate (Alice + Carol),
    // add Bob (Editor), grant history of phase 1 to Bob, handoff manager to Carol, transfer ownership to Bob.
    let dist_1 = source
        .kernel()
        .unwrap()
        .prepare_key_distribution(
            &alice.caller(source.kernel().unwrap()),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([2; 32]),
            &index_key,
            &mut Entropy(0x22),
        )
        .unwrap();
    let rot_1 = sign_domain_control(
        DOMAIN,
        dom_gen_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr_0,
        DomainChange::RotateSecret {
            distribution: Box::new(dist_1.distribution().clone()),
        },
        HistorySeal::empty(DOMAIN),
        2,
    );
    let rot_1_id = DomainControlId::from_object_id(rot_1.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(rot_1)),
            &mut Entropy(0x23),
        )
        .unwrap();
    source
        .finish_domain(
            DOMAIN,
            rot_1_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x24),
        )
        .unwrap();

    // Add Carol (Manager).
    let add_carol = sign_domain_control(
        DOMAIN,
        rot_1_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr_0,
        DomainChange::SetMember {
            user: carol.subject.user,
            role: Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
        },
        HistorySeal::empty(DOMAIN),
        3,
    );
    let add_carol_id = DomainControlId::from_object_id(add_carol.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_carol)),
            &mut Entropy(0x25),
        )
        .unwrap();
    source
        .finish_domain(
            DOMAIN,
            add_carol_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x26),
        )
        .unwrap();

    // Add Bob (Editor).
    let add_bob = sign_domain_control(
        DOMAIN,
        add_carol_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr_0,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        HistorySeal::empty(DOMAIN),
        4,
    );
    let add_bob_id = DomainControlId::from_object_id(add_bob.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_bob)),
            &mut Entropy(0x27),
        )
        .unwrap();
    source
        .finish_domain(
            DOMAIN,
            add_bob_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x28),
        )
        .unwrap();

    // GrantHistory of phase 1 (rot_1_id) to Bob.
    let grant_plan = source
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &alice.caller(source.kernel().unwrap()),
            DOMAIN,
            rot_1_id,
            &CanonicalSet::new(vec![bob.subject.user]),
            IntentNonce::from_bytes([5; 32]),
        )
        .unwrap();
    let grant = source
        .kernel()
        .unwrap()
        .prepare_history_key_grant(
            &alice.caller(source.kernel().unwrap()),
            &grant_plan,
            dist_1.secret(),
            &mut Entropy(0x29),
        )
        .unwrap();
    let grant_rec = sign_domain_control(
        DOMAIN,
        add_bob_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr_0,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        HistorySeal::empty(DOMAIN),
        5,
    );
    let grant_rec_id = DomainControlId::from_object_id(grant_rec.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(grant_rec)),
            &mut Entropy(0x2a),
        )
        .unwrap();

    // Handoff to Carol (stays pending as does TransferOwnership, since ObserveDomain works on pending base).
    let mgr_1 =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x2b)).unwrap();
    let handoff = sign_domain_control(
        DOMAIN,
        grant_rec_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr_0,
        DomainChange::Handoff {
            manager: Appointment::new(1, carol.subject, &mgr_1).unwrap(),
            host: carol.reference(source.kernel().unwrap()),
        },
        HistorySeal::empty(DOMAIN),
        6,
    );
    let handoff_id = DomainControlId::from_object_id(handoff.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(handoff)),
            &mut Entropy(0x2c),
        )
        .unwrap();

    // TransferOwnership to Bob hosted by Carol's manager key at term 1 -> new term 2 under Bob.
    let mgr_2 =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x2d)).unwrap();
    let transfer = sign_domain_control(
        DOMAIN,
        handoff_id,
        1,
        &alice,
        alice.genesis.id(),
        &carol,
        carol.genesis.id(),
        &mgr_1,
        DomainChange::TransferOwnership {
            to: bob.subject.user,
            manager: Appointment::new(2, bob.subject, &mgr_2).unwrap(),
            host: bob.reference(source.kernel().unwrap()),
        },
        HistorySeal::empty(DOMAIN),
        7,
    );
    let transfer_id = DomainControlId::from_object_id(transfer.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(transfer)),
            &mut Entropy(0x2e),
        )
        .unwrap();

    // Receiver (Bob) starts without domain and without Carol.
    let audit = Audit::default();
    let mut receiver = init_session_users(
        AuditedRepository {
            inner: TestRepository::default(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0x30,
    );
    let (_, bob_link) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let mut session_invalid = Box::pin(bob_link.1.invalidated());

    // Missing expected_genesis on uninitialized domain is rejected before discovery/round.
    assert_eq!(
        receiver
            .begin_domain_control_discovery(&bob_link.1, &bob_link.0, DOMAIN, None)
            .map(|_| ()),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );

    let discovery = receiver
        .begin_domain_control_discovery(&bob_link.1, &bob_link.0, DOMAIN, Some(dom_gen_id))
        .unwrap();
    // Empty seeds on Bootstrap fail InvalidChange.
    let err_empty = receiver.start_replica_domain_control_round(
        discovery,
        &bob_link.1,
        &bob_link.0,
        &CanonicalSet::new(vec![]),
    );
    assert!(matches!(
        err_empty,
        Err(IntentError::Rule(RuleError::InvalidChange))
    ));

    let mut round = receiver
        .begin_replica_domain_control_round(
            &bob_link.1,
            &bob_link.0,
            DOMAIN,
            Some(dom_gen_id),
            &CanonicalSet::new(vec![transfer_id]),
        )
        .unwrap();

    let mut fetched = Vec::new();
    let mut retained = Vec::new();
    let mut saw_carol_pause = false;
    loop {
        let step = receiver
            .advance_replica_domain_control(
                &mut round,
                &bob_link.1,
                &bob_link.0,
                &mut Entropy(0x40),
            )
            .unwrap();
        match step {
            ReplicaDomainControlStep::Fetch(id) => {
                fetched.push(id);
                // First test Unavailable idempotence & duplicate Staged before supplying real one.
                if id == grant_rec_id && !saw_carol_pause {
                    assert_eq!(
                        receiver.supply_replica_domain_control(
                            &mut round,
                            &bob_link.1,
                            &bob_link.0,
                            id,
                            ReplicaDomainControlResponse::Unavailable,
                        ),
                        Ok(ReplicaDomainControlRoundInput::Unavailable)
                    );
                    assert_eq!(
                        receiver.advance_replica_domain_control(
                            &mut round,
                            &bob_link.1,
                            &bob_link.0,
                            &mut NoEntropy,
                        ),
                        Ok(ReplicaDomainControlStep::Fetch(id))
                    );
                }
                let resp = domain_response(&source, DOMAIN, id);
                assert_eq!(
                    receiver.supply_replica_domain_control(
                        &mut round,
                        &bob_link.1,
                        &bob_link.0,
                        id,
                        resp.clone(),
                    ),
                    Ok(ReplicaDomainControlRoundInput::Staged)
                );
                // Zero commits occurred anywhere in Phase 1!
                assert!(receiver.kernel().unwrap().authority(DOMAIN).is_err());
            }
            ReplicaDomainControlStep::NeedUserControl { user, control } => {
                assert_eq!(user, carol.subject.user);
                assert_eq!(control, carol.genesis.id());
                assert!(!saw_carol_pause);
                saw_carol_pause = true;
                // No commits have occurred yet when pausing for Carol!
                assert!(receiver.kernel().unwrap().authority(DOMAIN).is_err());
                // Repeating advance before Carol arrives re-emits the same NeedUserControl cleanly.
                assert_eq!(
                    receiver.advance_replica_domain_control(
                        &mut round,
                        &bob_link.1,
                        &bob_link.0,
                        &mut NoEntropy,
                    ),
                    Ok(ReplicaDomainControlStep::NeedUserControl { user, control })
                );
                sync_participant_from_source(
                    &mut receiver,
                    &bob_link,
                    &source,
                    DOMAIN,
                    user,
                    control,
                    0x50,
                );
            }
            ReplicaDomainControlStep::Retained(id) => {
                // Phase 1 fetched all 7 controls; now Phase 2 commits topologically!
                assert!(saw_carol_pause);
                retained.push(id);
            }
            ReplicaDomainControlStep::Settled(id) => {
                panic!("unexpected Settled({id:?}) without recovery")
            }
            ReplicaDomainControlStep::Complete => break,
        }
    }
    assert!(saw_carol_pause);
    assert_eq!(
        fetched,
        vec![
            transfer_id,
            handoff_id,
            grant_rec_id,
            add_bob_id,
            add_carol_id,
            rot_1_id,
            dom_gen_id
        ]
    );
    assert_eq!(
        retained,
        vec![
            dom_gen_id,
            rot_1_id,
            add_carol_id,
            add_bob_id,
            grant_rec_id,
            handoff_id,
            transfer_id
        ]
    );
    // Domain commits preserved the live DeviceSession!
    assert!(
        std::future::Future::poll(
            session_invalid.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop())
        )
        .is_pending()
    );
    receiver
        .kernel()
        .unwrap()
        .check_device_session(&bob_link.1, &bob_link.0)
        .unwrap();

    // Duplicate late Retained delivery uses zero reads/commits/entropy.
    let reads_before = audit.reads.get();
    let commits_before = audit.commits.get();
    assert_eq!(
        receiver.supply_replica_domain_control(
            &mut round,
            &bob_link.1,
            &bob_link.0,
            dom_gen_id,
            ReplicaDomainControlResponse::Genesis(Box::new(dom_gen)),
        ),
        Ok(ReplicaDomainControlRoundInput::Retained)
    );
    assert_eq!(audit.reads.get(), reads_before);
    assert_eq!(audit.commits.get(), commits_before);

    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control(),
        Err(RuleError::WaitingSeal)
    );
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .heads(),
        CanonicalSet::new(vec![transfer_id])
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bootstrap_rejects_mismatched_anchor_and_non_participant_without_mutations() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);

    let (mut source, mgr) = setup(&[&alice, &bob, &carol]);
    let add_carol = sign_domain_control(
        DOMAIN,
        source
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .heads()
            .as_slice()[0],
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::SetMember {
            user: carol.subject.user,
            role: Some(Role::Viewer),
        },
        HistorySeal::empty(DOMAIN),
        1,
    );
    let add_carol_id = DomainControlId::from_object_id(add_carol.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_carol)),
            &mut Entropy(0x12),
        )
        .unwrap();
    let gen_id = source
        .local_control_evidence(ControlEvidenceKey::Domain(
            DOMAIN,
            source
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .heads()
                .as_slice()[0],
        ))
        .unwrap()
        .map(|_| ());
    let _ = gen_id;
    let alice_gen_id = source
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .genesis;

    // Wrong genesis expectation fails on Genesis arrival during supply.
    let audit = Audit::default();
    let mut bob_session = init_session_users(
        AuditedRepository {
            inner: TestRepository::default(),
            audit: audit.clone(),
        },
        &[&alice, &bob, &carol],
        0x20,
    );
    let (_, link) = connect(
        source.kernel().unwrap(),
        &alice,
        bob_session.kernel().unwrap(),
        &bob,
    );
    let wrong_genesis = DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    let mut bad_anchor_round = bob_session
        .begin_replica_domain_control_round(
            &link.1,
            &link.0,
            DOMAIN,
            Some(wrong_genesis),
            &CanonicalSet::new(vec![alice_gen_id]),
        )
        .unwrap();
    assert_eq!(
        bob_session.advance_replica_domain_control(
            &mut bad_anchor_round,
            &link.1,
            &link.0,
            &mut NoEntropy,
        ),
        Ok(ReplicaDomainControlStep::Fetch(alice_gen_id))
    );
    assert_eq!(
        bob_session.supply_replica_domain_control(
            &mut bad_anchor_round,
            &link.1,
            &link.0,
            alice_gen_id,
            domain_response(&source, DOMAIN, alice_gen_id),
        ),
        Err(IntentError::Rule(RuleError::WrongScope))
    );

    // Correct genesis anchor, but chain only has Alice + Carol (Bob is NOT a participant!).
    let commits = audit.commits.get();
    let mut round = bob_session
        .begin_replica_domain_control_round(
            &link.1,
            &link.0,
            DOMAIN,
            Some(alice_gen_id),
            &CanonicalSet::new(vec![add_carol_id]),
        )
        .unwrap();
    loop {
        match bob_session.advance_replica_domain_control(
            &mut round,
            &link.1,
            &link.0,
            &mut NoEntropy,
        ) {
            Ok(ReplicaDomainControlStep::Fetch(id)) => {
                assert_eq!(
                    bob_session.supply_replica_domain_control(
                        &mut round,
                        &link.1,
                        &link.0,
                        id,
                        domain_response(&source, DOMAIN, id),
                    ),
                    Ok(ReplicaDomainControlRoundInput::Staged)
                );
            }
            Err(IntentError::Rule(RuleError::NotAuthorized)) => break,
            other => panic!("unexpected step for non-participant bootstrap: {other:?}"),
        }
    }
    assert_eq!(audit.commits.get(), commits);
    assert!(bob_session.kernel().unwrap().authority(DOMAIN).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn provenance_rejects_forged_and_unauthorized_records_before_participant_queries() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);

    let (mut source, mgr) = setup(&[&alice, &bob]);
    let base_id = source
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let alice_gen_resp = domain_response(&source, DOMAIN, base_id);

    let (mut receiver, _rx_mgr) = setup(&[&alice, &bob]);
    let _ = connect(
        source.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    // Wait: make Bob a member on receiver so we test Established, OR test Bootstrap with Alice/Bob!
    // Add Bob cleanly to both first.
    let add_bob = sign_domain_control(
        DOMAIN,
        base_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        HistorySeal::empty(DOMAIN),
        1,
    );
    let add_bob_id = DomainControlId::from_object_id(add_bob.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_bob.clone())),
            &mut Entropy(0x10),
        )
        .unwrap();
    source
        .finish_domain(
            DOMAIN,
            add_bob_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x11),
        )
        .unwrap();

    // Receiver starts without DOMAIN at all so Bootstrap stages Genesis + RotateSecret easily,
    // or Established after bootstrapping base_id. Let's sync add_bob_id into receiver first.
    let _ = alice_gen_resp;
    receiver
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_bob)),
            &mut Entropy(0x10),
        )
        .unwrap();
    receiver
        .finish_domain(
            DOMAIN,
            add_bob_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x11),
        )
        .unwrap();
    let (_, link) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );

    // 1. Valid manager signs RotateSecret with Carol (unknown to receiver, not in member list!) -> RecipientsMismatch BEFORE NeedUserControl.
    let fake_identities = BTreeMap::from([
        (alice.subject.user, alice.genesis.id()),
        (bob.subject.user, bob.genesis.id()),
        (carol.subject.user, carol.genesis.id()),
    ]);
    let fake_shard = protocol_types::envelope::KeyEnvelopeShardV1 {
        shard_index: 0,
        first_user: *fake_identities.first_key_value().unwrap().0,
        last_user: *fake_identities.last_key_value().unwrap().0,
        identities: fake_identities,
        recipients: vec![],
        envelopes: vec![],
        index_envelopes: vec![],
    };
    let fake_plan_root = fake_shard.plan_leaf_id();
    let fake_shards_root = fake_shard.shard_leaf_id();
    let fake_context = replica_kernel::keys::KeyDistribution::context_for_parts(
        DOMAIN,
        add_bob_id,
        2,
        PROFILE,
        IntentNonce::from_bytes([9; 32]),
        3,
        0,
        1,
        fake_plan_root,
    );
    let fake_dist = replica_kernel::keys::KeyDistribution {
        domain: DOMAIN,
        base: add_bob_id,
        phase: 2,
        profile: PROFILE,
        nonce: IntentNonce::from_bytes([9; 32]),
        member_count: 3,
        recipient_count: 0,
        shard_count: 1,
        plan_root: fake_plan_root,
        shards_root: fake_shards_root,
        commitment: protocol_crypto::PhaseSecret::generate(&mut Entropy(0x15))
            .unwrap()
            .commitment(&fake_context),
        payload: replica_kernel::keys::KeyDistributionPayload::Inline(Box::new(fake_shard)),
    };
    let bad_members_rot = sign_domain_control(
        DOMAIN,
        add_bob_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::RotateSecret {
            distribution: Box::new(fake_dist.clone()),
        },
        HistorySeal::empty(DOMAIN),
        2,
    );
    let bad_members_id = DomainControlId::from_object_id(bad_members_rot.object_id());
    let mut round = receiver
        .begin_replica_domain_control_round(
            &link.1,
            &link.0,
            DOMAIN,
            None,
            &CanonicalSet::new(vec![bad_members_id]),
        )
        .unwrap();
    assert_eq!(
        receiver.advance_replica_domain_control(&mut round, &link.1, &link.0, &mut NoEntropy),
        Ok(ReplicaDomainControlStep::Fetch(bad_members_id))
    );
    assert_eq!(
        receiver.supply_replica_domain_control(
            &mut round,
            &link.1,
            &link.0,
            bad_members_id,
            ReplicaDomainControlResponse::Control(Box::new(bad_members_rot)),
        ),
        Ok(ReplicaDomainControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_replica_domain_control(&mut round, &link.1, &link.0, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::RecipientsMismatch))
    );

    // 2. Forged manager key signs Handoff to unknown Carol -> fails signature BEFORE NeedUserControl(Carol).
    let evil_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x90)).unwrap();
    let carol_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x91)).unwrap();
    let _ = index_key;
    let forged_handoff = sign_domain_control(
        DOMAIN,
        add_bob_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &evil_mgr,
        DomainChange::Handoff {
            manager: Appointment::new(1, carol.subject, &carol_mgr).unwrap(),
            host: DeviceRef {
                subject: carol.subject,
                control: carol.genesis.id(),
            },
        },
        HistorySeal::empty(DOMAIN),
        3,
    );
    let forged_id = DomainControlId::from_object_id(forged_handoff.object_id());
    let mut round2 = receiver
        .begin_replica_domain_control_round(
            &link.1,
            &link.0,
            DOMAIN,
            None,
            &CanonicalSet::new(vec![forged_id]),
        )
        .unwrap();
    assert_eq!(
        receiver.advance_replica_domain_control(&mut round2, &link.1, &link.0, &mut NoEntropy),
        Ok(ReplicaDomainControlStep::Fetch(forged_id))
    );
    assert_eq!(
        receiver.supply_replica_domain_control(
            &mut round2,
            &link.1,
            &link.0,
            forged_id,
            ReplicaDomainControlResponse::Control(Box::new(forged_handoff)),
        ),
        Ok(ReplicaDomainControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_replica_domain_control(&mut round2, &link.1, &link.0, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::InvalidSignature
        )))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn diamond_recovery_settles_empty_selected_and_rejects_non_empty_pending_selected() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);

    let (mut source, mgr) = setup(&[&alice, &bob]);
    let base_id = source
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let source_link_rec = sign_domain_control(
        DOMAIN,
        base_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        HistorySeal::empty(DOMAIN),
        1,
    );
    let add_bob_id = DomainControlId::from_object_id(source_link_rec.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(source_link_rec)),
            &mut Entropy(0x10),
        )
        .unwrap();

    // Two fork branches on top of pending `add_bob_id`: `bob_viewer` and a non-empty `seal_branch`.
    let bob_viewer = sign_domain_control(
        DOMAIN,
        add_bob_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        HistorySeal::empty(DOMAIN),
        2,
    );
    let bob_viewer_id = DomainControlId::from_object_id(bob_viewer.object_id());

    // Build a real fact so `seal_branch` has a non-empty HistorySeal!
    let mut source_for_seal = init_session_users(TestRepository::default(), &[&alice, &bob], 0x40);
    let seal_index_key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let genesis_copy = match source
        .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, base_id))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::DomainGenesis(g) => *g,
        _ => unreachable!(),
    };
    source_for_seal
        .apply_control(
            ControlTransition::CreateDomain(Box::new(genesis_copy)),
            &mut Entropy(0x41),
        )
        .unwrap();
    let rot_dist = source_for_seal
        .kernel()
        .unwrap()
        .prepare_key_distribution(
            &alice.caller(source_for_seal.kernel().unwrap()),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([10; 32]),
            &seal_index_key,
            &mut Entropy(0x42),
        )
        .unwrap();
    let rot_for_seal = sign_domain_control(
        DOMAIN,
        base_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::RotateSecret {
            distribution: Box::new(rot_dist.distribution().clone()),
        },
        HistorySeal::empty(DOMAIN),
        10,
    );
    let rot_for_seal_id = DomainControlId::from_object_id(rot_for_seal.object_id());
    source_for_seal
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(rot_for_seal)),
            &mut Entropy(0x43),
        )
        .unwrap();
    source_for_seal
        .finish_domain(
            DOMAIN,
            rot_for_seal_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x44),
        )
        .unwrap();
    let non_empty_seal = HistorySeal {
        root: HistorySealId::from_bytes([0xde; 32]),
    };

    // On source, create the fork {bob_viewer_id, seal_branch_id} over add_bob_id!
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(bob_viewer)),
            &mut Entropy(0x11),
        )
        .unwrap();
    let seal_branch = sign_domain_control(
        DOMAIN,
        add_bob_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::Seal,
        non_empty_seal,
        3,
    );
    let seal_branch_id = DomainControlId::from_object_id(seal_branch.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(seal_branch.clone())),
            &mut Entropy(0x12),
        )
        .unwrap();

    // Case A: Non-empty pending `selected = seal_branch_id` fails closed with `WaitingSeal` in Phase 1!
    let rec_key_bad =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x70)).unwrap();
    let bad_recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.subject.user,
            parents: CanonicalSet::new(vec![bob_viewer_id, seal_branch_id]),
            selected: seal_branch_id,
            manager: Appointment::new(1, alice.subject, &rec_key_bad).unwrap(),
            host: alice.reference(source.kernel().unwrap()),
            nonce: IntentNonce::from_bytes([11; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    let bad_recovery_id = bad_recovery.id();
    let (mut receiver, _) = setup(&[&alice, &bob]);
    let (_, link) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let mut bad_round = receiver
        .begin_replica_domain_control_round(
            &link.1,
            &link.0,
            DOMAIN,
            None,
            &CanonicalSet::new(vec![bad_recovery_id]),
        )
        .unwrap();
    loop {
        match receiver.advance_replica_domain_control(
            &mut bad_round,
            &link.1,
            &link.0,
            &mut NoEntropy,
        ) {
            Ok(ReplicaDomainControlStep::Fetch(id)) => {
                let resp = if id == bad_recovery_id {
                    ReplicaDomainControlResponse::Recovery(Box::new(bad_recovery.clone()))
                } else {
                    domain_response(&source, DOMAIN, id)
                };
                assert_eq!(
                    receiver.supply_replica_domain_control(
                        &mut bad_round,
                        &link.1,
                        &link.0,
                        id,
                        resp
                    ),
                    Ok(ReplicaDomainControlRoundInput::Staged)
                );
            }
            Err(IntentError::Rule(RuleError::WaitingSeal)) => break,
            other => panic!("expected WaitingSeal, got {other:?}"),
        }
    }
    // Nothing committed!
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .heads(),
        CanonicalSet::new(vec![base_id])
    );

    // Case B: Empty-seal `selected = add_bob_id` settles add_bob_id first, skips settling fork branches, and commits recovery!
    let mut settled_source = init_session_users(TestRepository::default(), &[&alice, &bob], 0x60);
    for id in [base_id, add_bob_id, bob_viewer_id, seal_branch_id] {
        let trans = match source
            .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, id))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::DomainGenesis(g) => ControlTransition::CreateDomain(g),
            ControlEvidence::DomainControl(c) => ControlTransition::ObserveDomain(c),
            _ => unreachable!(),
        };
        settled_source
            .apply_control(trans, &mut Entropy(0x61))
            .unwrap();
    }
    settled_source
        .finish_domain(
            DOMAIN,
            add_bob_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x62),
        )
        .unwrap();
    let rec_key_ok =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x71)).unwrap();
    let ok_recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.subject.user,
            parents: CanonicalSet::new(vec![bob_viewer_id, seal_branch_id]),
            selected: add_bob_id,
            manager: Appointment::new(1, alice.subject, &rec_key_ok).unwrap(),
            host: alice.reference(settled_source.kernel().unwrap()),
            nonce: IntentNonce::from_bytes([12; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    let ok_recovery_id = ok_recovery.id();
    settled_source
        .apply_control(
            ControlTransition::RecoverDomain(Box::new(ok_recovery)),
            &mut Entropy(0x63),
        )
        .unwrap();

    let mut steps = Vec::new();
    let mut good_round = receiver
        .begin_replica_domain_control_round(
            &link.1,
            &link.0,
            DOMAIN,
            None,
            &CanonicalSet::new(vec![ok_recovery_id]),
        )
        .unwrap();
    let mut fetched_ids = Vec::new();
    loop {
        match receiver
            .advance_replica_domain_control(&mut good_round, &link.1, &link.0, &mut Entropy(0x64))
            .unwrap()
        {
            ReplicaDomainControlStep::Fetch(id) => {
                fetched_ids.push(id);
                let resp = domain_response(&settled_source, DOMAIN, id);
                assert_eq!(
                    receiver.supply_replica_domain_control(
                        &mut good_round,
                        &link.1,
                        &link.0,
                        id,
                        resp
                    ),
                    Ok(ReplicaDomainControlRoundInput::Staged)
                );
            }
            step @ (ReplicaDomainControlStep::Retained(_)
            | ReplicaDomainControlStep::Settled(_)) => steps.push(step),
            ReplicaDomainControlStep::NeedUserControl { .. } => {
                panic!("all participants already retained")
            }
            ReplicaDomainControlStep::Complete => break,
        }
    }
    // `add_bob_id` is shared ancestor of both fork branches: fetched only once!
    assert_eq!(
        fetched_ids.iter().filter(|id| **id == add_bob_id).count(),
        1
    );
    let ordered_branches = CanonicalSet::new(vec![bob_viewer_id, seal_branch_id]);
    assert_eq!(
        steps,
        vec![
            ReplicaDomainControlStep::Retained(add_bob_id),
            ReplicaDomainControlStep::Retained(ordered_branches.as_slice()[0]),
            ReplicaDomainControlStep::Retained(ordered_branches.as_slice()[1]),
            ReplicaDomainControlStep::Settled(add_bob_id),
            ReplicaDomainControlStep::Retained(ok_recovery_id),
        ]
    );
    let authority = receiver.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(authority.status(), ControlStatus::Ready);
    assert_eq!(authority.current_control(), Ok(ok_recovery_id));
    assert_eq!(authority.can_read(bob.subject.user), Ok(()));
    assert_eq!(
        authority.can_edit(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn management_host_retirement_during_participant_wait_suspends_observe_after_repreview() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);

    let mut source = init_session_users(TestRepository::default(), &[&alice, &bob, &carol], 0x10);
    let dom_mgr0 =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x20)).unwrap();
    let dom_gen = DomainGenesis::sign(
        DOMAIN,
        alice.reference(source.kernel().unwrap()),
        Appointment::new(0, alice.subject, &dom_mgr0).unwrap(),
        alice.reference(source.kernel().unwrap()),
        DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([1; 32]),
        &alice.device,
    )
    .unwrap();
    let dom_gen_id = dom_gen.id();
    source
        .apply_control(
            ControlTransition::CreateDomain(Box::new(dom_gen.clone())),
            &mut Entropy(0x21),
        )
        .unwrap();

    // Add Bob (Editor) & Carol (Manager), handoff to Carol, then add Dave? Even simpler:
    // Carol retires her device AFTER Carol took over as domain manager, and Dave (actor 70) is needed in a later SetMember.
    let dave = Actor::new(70);
    let mut full_source = init_session_users(
        TestRepository::default(),
        &[&alice, &bob, &carol, &dave],
        0x10,
    );
    full_source
        .apply_control(
            ControlTransition::CreateDomain(Box::new(dom_gen.clone())),
            &mut Entropy(0x21),
        )
        .unwrap();
    let add_bob = sign_domain_control(
        DOMAIN,
        dom_gen_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &dom_mgr0,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        HistorySeal::empty(DOMAIN),
        2,
    );
    let add_bob_id = DomainControlId::from_object_id(add_bob.object_id());
    full_source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_bob.clone())),
            &mut Entropy(0x22),
        )
        .unwrap();
    let add_carol = sign_domain_control(
        DOMAIN,
        add_bob_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &dom_mgr0,
        DomainChange::SetMember {
            user: carol.subject.user,
            role: Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
        },
        HistorySeal::empty(DOMAIN),
        3,
    );
    let add_carol_id = DomainControlId::from_object_id(add_carol.object_id());
    full_source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_carol.clone())),
            &mut Entropy(0x23),
        )
        .unwrap();
    let dom_mgr1 =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x24)).unwrap();
    let handoff = sign_domain_control(
        DOMAIN,
        add_carol_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &dom_mgr0,
        DomainChange::Handoff {
            manager: Appointment::new(1, carol.subject, &dom_mgr1).unwrap(),
            host: carol.reference(full_source.kernel().unwrap()),
        },
        HistorySeal::empty(DOMAIN),
        4,
    );
    let handoff_id = DomainControlId::from_object_id(handoff.object_id());
    full_source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(handoff.clone())),
            &mut Entropy(0x25),
        )
        .unwrap();

    // Now Carol retires her initial device on a forked/newer user control `carol_retire`.
    let carol_dev2 = DeviceSigningKey::generate(&mut Entropy(0x80)).unwrap();
    let carol_mgr2 =
        ManagementSigningKey::generate(ControlScope::User(carol.subject.user), &mut Entropy(0x81))
            .unwrap();
    let carol_sub2 = Subject {
        user: carol.subject.user,
        device: carol_dev2.device_id(),
    };
    let carol_retire = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(carol.subject.user),
                predecessor: carol.genesis.id(),
                term: 0,
                requester: carol.reference(full_source.kernel().unwrap()),
                nonce: IntentNonce::from_bytes([8; 32]),
                action: DeviceChanges {
                    enroll: vec![
                        DeviceRegistration::sign(
                            carol.subject.user,
                            EndpointId::from_bytes([0x82; 32]),
                            [0x83; 32],
                            &carol_dev2,
                        )
                        .unwrap(),
                    ],
                    retire: CanonicalSet::new(vec![carol.subject.device]),
                    next_manager: Some(Appointment::new(1, carol_sub2, &carol_mgr2).unwrap()),
                },
            },
            &carol.device,
        )
        .unwrap(),
        carol.reference(full_source.kernel().unwrap()),
        &carol.manager,
    )
    .unwrap();
    let carol_retire_id = UserControlId::from_object_id(carol_retire.object_id());
    source
        .apply_control(
            ControlTransition::ObserveUser(Box::new(carol_retire)),
            &mut Entropy(0x84),
        )
        .unwrap();

    // Receiver (Bob) already has Established domain at `handoff_id` with Carol's genesis active.
    let mut receiver = init_session_users(TestRepository::default(), &[&alice, &bob, &carol], 0x30);
    for t in [
        ControlTransition::CreateDomain(Box::new(dom_gen)),
        ControlTransition::ObserveDomain(Box::new(add_bob)),
        ControlTransition::ObserveDomain(Box::new(add_carol)),
        ControlTransition::ObserveDomain(Box::new(handoff)),
    ] {
        receiver.apply_control(t, &mut Entropy(0x31)).unwrap();
    }

    // Create another control `rotate_with_carol_old` (Wait: need a transition requiring a missing user control so NeedUserControl pauses!).
    // `add_dave` isn't asking for Dave's UserControlId because SetMember has no DeviceRef for Dave.
    // Instead, suppose we sync Bob's domain to a state BEFORE `handoff_id`, i.e., `add_bob_id`, and receiver does NOT have Carol yet:
    // Stage [add_carol, handoff] on receiver: `add_carol` needs nothing, `handoff` pauses with NeedUserControl(Carol, carol.genesis).
    // While paused, we sync `carol_retire_id` (the head of Carol in `source`!) instead of just genesis, retiring Carol's genesis device!
    let mut receiver2 = init_session_users(TestRepository::default(), &[&alice, &bob], 0x35);
    receiver2
        .apply_control(
            full_source
                .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, dom_gen_id))
                .unwrap()
                .map(|e| match e {
                    ControlEvidence::DomainGenesis(g) => ControlTransition::CreateDomain(g),
                    _ => unreachable!(),
                })
                .unwrap(),
            &mut Entropy(0x36),
        )
        .unwrap();
    {
        let trans = match full_source
            .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, add_bob_id))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::DomainControl(c) => ControlTransition::ObserveDomain(c),
            _ => unreachable!(),
        };
        receiver2.apply_control(trans, &mut Entropy(0x37)).unwrap();
    }
    let (_, link2) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver2.kernel().unwrap(),
        &bob,
    );
    let mut round = receiver2
        .begin_replica_domain_control_round(
            &link2.1,
            &link2.0,
            DOMAIN,
            None,
            &CanonicalSet::new(vec![handoff_id]),
        )
        .unwrap();
    let mut paused = false;
    loop {
        match receiver2.advance_replica_domain_control(
            &mut round,
            &link2.1,
            &link2.0,
            &mut NoEntropy,
        ) {
            Ok(ReplicaDomainControlStep::Fetch(id)) => {
                assert_eq!(
                    receiver2.supply_replica_domain_control(
                        &mut round,
                        &link2.1,
                        &link2.0,
                        id,
                        domain_response(&full_source, DOMAIN, id),
                    ),
                    Ok(ReplicaDomainControlRoundInput::Staged)
                );
            }
            Ok(ReplicaDomainControlStep::NeedUserControl { user, .. }) => {
                assert_eq!(user, carol.subject.user);
                assert!(!paused);
                paused = true;
                // Sync Carol's head (`carol_retire_id`) which brings BOTH genesis and retirement!
                sync_participant_from_source(
                    &mut receiver2,
                    &link2,
                    &source,
                    DOMAIN,
                    user,
                    carol_retire_id,
                    0x50,
                );
            }
            Err(IntentError::Rule(RuleError::DeviceRetired)) => break,
            other => panic!("expected DeviceRetired after re-preview, got {other:?}"),
        }
    }
    assert!(paused);

    // Also test Established domain: receiver already holds `handoff_id` settled under Carol as
    // management host, stages `[add_dave, handoff_to_dave]`, pauses at NeedUserControl(Dave),
    // receives Carol's retirement (suspending DOMAIN) + Dave, and rejects ObserveDomain on
    // re-preview while DomainRecovery across the same pause heals DOMAIN.
    let mut est_source = init_session_users(
        TestRepository::default(),
        &[&alice, &bob, &carol, &dave],
        0x40,
    );
    for id in [dom_gen_id, add_bob_id, add_carol_id, handoff_id] {
        let trans = match full_source
            .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, id))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::DomainGenesis(g) => ControlTransition::CreateDomain(g),
            ControlEvidence::DomainControl(c) => ControlTransition::ObserveDomain(c),
            _ => unreachable!(),
        };
        est_source.apply_control(trans, &mut Entropy(0x41)).unwrap();
        if id != dom_gen_id {
            est_source
                .finish_domain(
                    DOMAIN,
                    id,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x42),
                )
                .unwrap();
        }
    }
    let add_dave = sign_domain_control(
        DOMAIN,
        handoff_id,
        1,
        &alice,
        alice.genesis.id(),
        &carol,
        carol.genesis.id(),
        &dom_mgr1,
        DomainChange::SetMember {
            user: dave.subject.user,
            role: Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
        },
        HistorySeal::empty(DOMAIN),
        9,
    );
    let add_dave_id = DomainControlId::from_object_id(add_dave.object_id());
    est_source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_dave)),
            &mut Entropy(0x43),
        )
        .unwrap();
    let dom_mgr2 =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x44)).unwrap();
    let handoff_dave = sign_domain_control(
        DOMAIN,
        add_dave_id,
        1,
        &alice,
        alice.genesis.id(),
        &carol,
        carol.genesis.id(),
        &dom_mgr1,
        DomainChange::Handoff {
            manager: Appointment::new(2, dave.subject, &dom_mgr2).unwrap(),
            host: dave.reference(est_source.kernel().unwrap()),
        },
        HistorySeal::empty(DOMAIN),
        10,
    );
    let handoff_dave_id = DomainControlId::from_object_id(handoff_dave.object_id());
    est_source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(handoff_dave)),
            &mut Entropy(0x45),
        )
        .unwrap();

    // Separate session where `handoff_id` is settled, plus Owner recovery hosted by Dave.
    let mut rec_source = init_session_users(
        TestRepository::default(),
        &[&alice, &bob, &carol, &dave],
        0x46,
    );
    for id in [dom_gen_id, add_bob_id, add_carol_id, handoff_id] {
        let trans = match full_source
            .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, id))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::DomainGenesis(g) => ControlTransition::CreateDomain(g),
            ControlEvidence::DomainControl(c) => ControlTransition::ObserveDomain(c),
            _ => unreachable!(),
        };
        rec_source.apply_control(trans, &mut Entropy(0x47)).unwrap();
        if id != dom_gen_id {
            rec_source
                .finish_domain(
                    DOMAIN,
                    id,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x48),
                )
                .unwrap();
        }
    }
    let rec_add_dave = sign_domain_control(
        DOMAIN,
        handoff_id,
        1,
        &alice,
        alice.genesis.id(),
        &carol,
        carol.genesis.id(),
        &dom_mgr1,
        DomainChange::SetMember {
            user: dave.subject.user,
            role: Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
        },
        HistorySeal::empty(DOMAIN),
        11,
    );
    let rec_add_dave_id = DomainControlId::from_object_id(rec_add_dave.object_id());
    rec_source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(rec_add_dave)),
            &mut Entropy(0x49),
        )
        .unwrap();
    rec_source
        .finish_domain(
            DOMAIN,
            rec_add_dave_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x4a),
        )
        .unwrap();
    let rec_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x4b)).unwrap();
    let dave_rec = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.subject.user,
            parents: CanonicalSet::new(vec![rec_add_dave_id]),
            selected: rec_add_dave_id,
            manager: Appointment::new(2, dave.subject, &rec_mgr).unwrap(),
            host: dave.reference(rec_source.kernel().unwrap()),
            nonce: IntentNonce::from_bytes([12; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    let dave_rec_id = dave_rec.id();
    rec_source
        .apply_control(
            ControlTransition::RecoverDomain(Box::new(dave_rec)),
            &mut Entropy(0x4c),
        )
        .unwrap();

    // Receiver A: settles handoff_id, stages [add_dave, handoff_dave], Carol retires mid-wait -> ManagementHostUnavailable!
    let mut receiver_obs =
        init_session_users(TestRepository::default(), &[&alice, &bob, &carol], 0x4d);
    for id in [dom_gen_id, add_bob_id, add_carol_id, handoff_id] {
        let trans = match full_source
            .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, id))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::DomainGenesis(g) => ControlTransition::CreateDomain(g),
            ControlEvidence::DomainControl(c) => ControlTransition::ObserveDomain(c),
            _ => unreachable!(),
        };
        receiver_obs
            .apply_control(trans, &mut Entropy(0x4e))
            .unwrap();
        if id != dom_gen_id {
            receiver_obs
                .finish_domain(
                    DOMAIN,
                    id,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x4f),
                )
                .unwrap();
        }
    }
    let (_, link_obs) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver_obs.kernel().unwrap(),
        &bob,
    );
    let mut round_obs = receiver_obs
        .begin_replica_domain_control_round(
            &link_obs.1,
            &link_obs.0,
            DOMAIN,
            Some(dom_gen_id),
            &CanonicalSet::new(vec![handoff_dave_id]),
        )
        .unwrap();
    let mut paused_obs = false;
    loop {
        match receiver_obs.advance_replica_domain_control(
            &mut round_obs,
            &link_obs.1,
            &link_obs.0,
            &mut NoEntropy,
        ) {
            Ok(ReplicaDomainControlStep::Fetch(id)) => {
                assert_eq!(
                    receiver_obs.supply_replica_domain_control(
                        &mut round_obs,
                        &link_obs.1,
                        &link_obs.0,
                        id,
                        domain_response(&est_source, DOMAIN, id),
                    ),
                    Ok(ReplicaDomainControlRoundInput::Staged)
                );
            }
            Ok(ReplicaDomainControlStep::NeedUserControl { user, control }) => {
                assert_eq!(user, dave.subject.user);
                paused_obs = true;
                sync_participant_from_source(
                    &mut receiver_obs,
                    &link_obs,
                    &source,
                    DOMAIN,
                    carol.subject.user,
                    carol_retire_id,
                    0x55,
                );
                sync_participant_from_source(
                    &mut receiver_obs,
                    &link_obs,
                    &full_source,
                    DOMAIN,
                    user,
                    control,
                    0x56,
                );
            }
            Err(IntentError::Rule(RuleError::ManagementHostUnavailable)) => break,
            other => panic!("expected ManagementHostUnavailable after suspension, got {other:?}"),
        }
    }
    assert!(paused_obs);
    assert_eq!(
        receiver_obs
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .heads(),
        CanonicalSet::new(vec![handoff_id])
    );

    // Receiver B: same Carol retirement before `RecoverDomain`, heals management_suspended when `RecoverDomain` commits.
    let mut receiver_rec =
        init_session_users(TestRepository::default(), &[&alice, &bob, &carol], 0x58);
    for id in [
        dom_gen_id,
        add_bob_id,
        add_carol_id,
        handoff_id,
        rec_add_dave_id,
    ] {
        let trans = match rec_source
            .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, id))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::DomainGenesis(g) => ControlTransition::CreateDomain(g),
            ControlEvidence::DomainControl(c) => ControlTransition::ObserveDomain(c),
            _ => unreachable!(),
        };
        receiver_rec
            .apply_control(trans, &mut Entropy(0x59))
            .unwrap();
        if id != dom_gen_id && id != rec_add_dave_id {
            receiver_rec
                .finish_domain(
                    DOMAIN,
                    id,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x5a),
                )
                .unwrap();
        }
    }
    let (_, link_rec) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver_rec.kernel().unwrap(),
        &bob,
    );
    let mut round_rec = receiver_rec
        .begin_replica_domain_control_round(
            &link_rec.1,
            &link_rec.0,
            DOMAIN,
            Some(dom_gen_id),
            &CanonicalSet::new(vec![dave_rec_id]),
        )
        .unwrap();
    let mut rec_steps = Vec::new();
    let mut paused_rec = false;
    loop {
        match receiver_rec
            .advance_replica_domain_control(
                &mut round_rec,
                &link_rec.1,
                &link_rec.0,
                &mut Entropy(0x5b),
            )
            .unwrap()
        {
            ReplicaDomainControlStep::Fetch(id) => {
                assert_eq!(
                    receiver_rec.supply_replica_domain_control(
                        &mut round_rec,
                        &link_rec.1,
                        &link_rec.0,
                        id,
                        domain_response(&rec_source, DOMAIN, id),
                    ),
                    Ok(ReplicaDomainControlRoundInput::Staged)
                );
            }
            ReplicaDomainControlStep::NeedUserControl { user, control } => {
                assert_eq!(user, dave.subject.user);
                paused_rec = true;
                sync_participant_from_source(
                    &mut receiver_rec,
                    &link_rec,
                    &source,
                    DOMAIN,
                    carol.subject.user,
                    carol_retire_id,
                    0x5c,
                );
                sync_participant_from_source(
                    &mut receiver_rec,
                    &link_rec,
                    &full_source,
                    DOMAIN,
                    user,
                    control,
                    0x5d,
                );
            }
            step @ (ReplicaDomainControlStep::Retained(_)
            | ReplicaDomainControlStep::Settled(_)) => rec_steps.push(step),
            ReplicaDomainControlStep::Complete => break,
        }
    }
    assert!(paused_rec);
    assert_eq!(
        rec_steps,
        vec![
            ReplicaDomainControlStep::Settled(rec_add_dave_id),
            ReplicaDomainControlStep::Retained(dave_rec_id),
        ]
    );
    assert_eq!(
        receiver_rec
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control(),
        Ok(dave_rec_id)
    );
    let _ = receiver;
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn phase_two_faults_distinguish_recover_from_cold_restart_and_allow_resumption() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut source, mgr) = setup(&[&alice, &bob]);
    let base_id = source
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let c1 = sign_domain_control(
        DOMAIN,
        base_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        HistorySeal::empty(DOMAIN),
        1,
    );
    let c1_id = DomainControlId::from_object_id(c1.object_id());
    let c2 = sign_domain_control(
        DOMAIN,
        c1_id,
        0,
        &alice,
        alice.genesis.id(),
        &alice,
        alice.genesis.id(),
        &mgr,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        HistorySeal::empty(DOMAIN),
        2,
    );
    let c2_id = DomainControlId::from_object_id(c2.object_id());
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(c1)),
            &mut Entropy(0x10),
        )
        .unwrap();
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(c2)),
            &mut Entropy(0x11),
        )
        .unwrap();

    for (fault_kind, expect_committed_on_reopen) in
        [(Fault::BeforeCommit, false), (Fault::AfterCommit, true)]
    {
        let fault = Rc::new(Cell::new(None));
        let inner = TestRepository::default();
        let (mut receiver, _) = setup_repository(
            FaultRepository {
                inner: inner.clone(),
                fault: fault.clone(),
            },
            &[&alice, &bob],
            0x20,
        );
        // Disable fault during setup (none triggered), set right before Phase 2 commit of c1!
        let (_, link) = connect(
            source.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let mut round = receiver
            .begin_replica_domain_control_round(
                &link.1,
                &link.0,
                DOMAIN,
                None,
                &CanonicalSet::new(vec![c2_id]),
            )
            .unwrap();
        for id in [c2_id, c1_id] {
            assert_eq!(
                receiver.advance_replica_domain_control(
                    &mut round,
                    &link.1,
                    &link.0,
                    &mut NoEntropy
                ),
                Ok(ReplicaDomainControlStep::Fetch(id))
            );
            assert_eq!(
                receiver.supply_replica_domain_control(
                    &mut round,
                    &link.1,
                    &link.0,
                    id,
                    domain_response(&source, DOMAIN, id),
                ),
                Ok(ReplicaDomainControlRoundInput::Staged)
            );
        }
        fault.set(Some(fault_kind));
        assert!(
            receiver
                .advance_replica_domain_control(&mut round, &link.1, &link.0, &mut Entropy(0x21))
                .is_err()
        );

        // Cold reopen sees only durable state: BeforeCommit -> base_id, AfterCommit -> c1_id.
        let mut reopened = ResourceSession::open(
            TestRepository {
                records: Rc::new(RefCell::new(inner.records.borrow().clone())),
            },
            STORE,
            store_key(),
            &mut Entropy(0x22),
        )
        .unwrap();
        let expected_after_reopen = if expect_committed_on_reopen {
            c1_id
        } else {
            base_id
        };
        assert_eq!(
            reopened
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .heads(),
            CanonicalSet::new(vec![expected_after_reopen])
        );

        // In-process recover commits the verified pending transition c1 cleanly, but rotates instance (ending old round).
        receiver.recover(&mut Entropy(0x23)).unwrap();
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .heads(),
            CanonicalSet::new(vec![c1_id])
        );
        assert_eq!(
            receiver.check_replica_domain_control_round(&round, &link.1, &link.0),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );

        // A fresh session & round skips retained c1 and finishes c2 cleanly!
        let (_, fresh_link) = connect(
            source.kernel().unwrap(),
            &alice,
            reopened.kernel().unwrap(),
            &bob,
        );
        let mut resume_round = reopened
            .begin_replica_domain_control_round(
                &fresh_link.1,
                &fresh_link.0,
                DOMAIN,
                None,
                &CanonicalSet::new(vec![c2_id]),
            )
            .unwrap();
        loop {
            match reopened
                .advance_replica_domain_control(
                    &mut resume_round,
                    &fresh_link.1,
                    &fresh_link.0,
                    &mut Entropy(0x24),
                )
                .unwrap()
            {
                ReplicaDomainControlStep::Fetch(id) => {
                    assert_eq!(
                        reopened.supply_replica_domain_control(
                            &mut resume_round,
                            &fresh_link.1,
                            &fresh_link.0,
                            id,
                            domain_response(&source, DOMAIN, id),
                        ),
                        Ok(ReplicaDomainControlRoundInput::Staged)
                    );
                }
                ReplicaDomainControlStep::Retained(_) => {}
                ReplicaDomainControlStep::Settled(id) => panic!("unexpected settled {id:?}"),
                ReplicaDomainControlStep::NeedUserControl { .. } => {
                    panic!("unexpected NeedUserControl")
                }
                ReplicaDomainControlStep::Complete => break,
            }
        }
        assert_eq!(
            reopened
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .heads(),
            CanonicalSet::new(vec![c2_id])
        );
    }
}
