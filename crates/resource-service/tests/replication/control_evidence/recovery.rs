use resource_core::RecoverySession;
use resource_core::identity::UserGenesis;
use resource_core::replication::RecoveryUserControlResponse;
use resource_core::{ControlRecord, Request, SignedRequest};
use resource_crypto::{RecoveryMaterialBinding, RecoveryMaterialCheck};
use resource_crypto::{RecoverySigner, RecoverySigningPurpose};
use resource_service::{ControlEvidence, ControlEvidenceKey};
use resource_types::replication::{RecoverySessionProof, RecoveryUserControlRequest};

use super::*;

fn recovery<R: Repository>(
    source: &ResourceSession<R>,
    actor: &Actor,
    connection: &AuthenticatedConnection,
    seed: u8,
) -> RecoverySession {
    let kernel = source.kernel().unwrap();
    let start = kernel
        .begin_recovery_session(connection, PROFILE, actor.subject.user, &mut Entropy(seed))
        .unwrap();
    let mut proof = RecoverySessionProof {
        challenge: start.challenge().clone(),
        signature: Ed25519Signature::from_bytes([0; 64]),
    };
    proof.signature = actor
        .root
        .sign_recovery(
            RecoverySigningPurpose::SessionAuthentication,
            &proof.body_bytes(),
        )
        .unwrap();
    kernel.finish_recovery_session(start, &proof).unwrap()
}

fn connection() -> AuthenticatedConnection {
    AuthenticatedConnection::new(
        EndpointId::from_bytes([0xa1; 32]),
        EndpointId::from_bytes([0xa2; 32]),
        SessionRole::Responder,
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn root_qualified_original_reads_cross_forks_without_domain_or_foreign_disclosure() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut source, _) = setup_repository(
        AuditedRepository {
            inner: TestRepository::default(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let link = connection();
    let old = recovery(&source, &bob, &link, 0x60);
    let device = DeviceSigningKey::generate(&mut Entropy(0x72)).unwrap();
    let changes = DeviceChanges {
        enroll: vec![
            DeviceRegistration::sign(
                bob.subject.user,
                EndpointId::from_bytes([0x73; 32]),
                [0x74; 32],
                &device,
            )
            .unwrap(),
        ],
        retire: CanonicalSet::new(vec![]),
        next_manager: None,
    };
    let a = user_record(&bob, bob.genesis.id(), changes.clone(), 1);
    let b = user_record(&bob, bob.genesis.id(), changes, 2);
    for record in [&a, &b] {
        source
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record.clone())),
                &mut Entropy(0x70),
            )
            .unwrap();
    }
    assert!(
        source
            .kernel()
            .unwrap()
            .authenticate(bob.subject, &bob.device)
            .is_err()
    );
    let before = audit.reads.get();
    assert_eq!(
        source.recovery_user_control(&old, &link, bob.subject.user, bob.genesis.id()),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(audit.reads.get(), before);
    let session = recovery(&source, &bob, &link, 0x61);
    let commits = audit.commits.get();
    for (id, expected) in [
        (
            bob.genesis.id(),
            ControlEvidence::UserGenesis(Box::new(bob.genesis.clone())),
        ),
        (
            UserControlId::from_object_id(a.object_id()),
            ControlEvidence::UserControl(Box::new(a)),
        ),
        (
            UserControlId::from_object_id(b.object_id()),
            ControlEvidence::UserControl(Box::new(b)),
        ),
    ] {
        assert_eq!(
            source.recovery_user_control(&session, &link, bob.subject.user, id),
            Ok(expected)
        );
    }
    assert_eq!(audit.reads.get(), before + 3);
    for (user, id) in [
        (alice.subject.user, alice.genesis.id()),
        (bob.subject.user, alice.genesis.id()),
        (
            bob.subject.user,
            UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
        ),
    ] {
        assert_eq!(
            source.recovery_user_control(&session, &link, user, id),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        );
    }
    assert_eq!(audit.reads.get(), before + 3);
    assert_eq!(audit.commits.get(), commits);
    assert_eq!(
        source
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn root_original_reads_recheck_connection_and_storage_recovery_barriers() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for close_during_read in [true, false] {
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        let (mut source, _) = setup_repository(
            AuditedRepository {
                inner: FaultRepository {
                    inner: TestRepository::default(),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        let link = connection();
        let session = recovery(&source, &bob, &link, 0x60);
        let before = audit.reads.get();
        if close_during_read {
            let guard = link.close_on_drop();
            *audit.on_read.borrow_mut() = Some(Box::new(move || drop(guard)));
            assert_eq!(
                source.recovery_user_control(&session, &link, bob.subject.user, bob.genesis.id()),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(audit.reads.get(), before + 1);
        } else {
            let charlie = Actor::new(50);
            fault.set(Some(Fault::BeforeCommit));
            assert!(
                source
                    .apply_control(
                        ControlTransition::InitializeUser {
                            genesis: Box::new(charlie.genesis.clone()),
                            expected_user: charlie.subject.user,
                            expected_profile: IDENTITY_PROFILE,
                        },
                        &mut Entropy(0x70)
                    )
                    .is_err()
            );
            assert_eq!(
                source.recovery_user_control(&session, &link, bob.subject.user, bob.genesis.id()),
                Err(IntentError::RecoveryRequired)
            );
            assert_eq!(audit.reads.get(), before);
            source.recover(&mut Entropy(0x80)).unwrap();
            let before = audit.reads.get();
            assert_eq!(
                source.recovery_user_control(&session, &link, bob.subject.user, bob.genesis.id()),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(audit.reads.get(), before);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn root_heads_and_typed_responses_cover_forked_and_retired_identities_with_zero_extra_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let fault = Rc::new(Cell::new(None));
    let (mut source, _) = setup_repository(
        AuditedRepository {
            inner: FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            },
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let link = connection();
    let device = DeviceSigningKey::generate(&mut Entropy(0x72)).unwrap();
    let peer_subject = Subject {
        user: bob.subject.user,
        device: device.device_id(),
    };
    let next_manager = ManagementSigningKey::generate(
        resource_types::control::ControlScope::User(bob.subject.user),
        &mut Entropy(0x71),
    )
    .unwrap();
    let changes = DeviceChanges {
        enroll: vec![
            DeviceRegistration::sign(
                bob.subject.user,
                EndpointId::from_bytes([0x73; 32]),
                [0x74; 32],
                &device,
            )
            .unwrap(),
        ],
        retire: CanonicalSet::new(vec![bob.device.device_id()]),
        next_manager: Some(Appointment::new(1, peer_subject, &next_manager).unwrap()),
    };
    let a = user_record(&bob, bob.genesis.id(), changes.clone(), 1);
    let b = user_record(&bob, bob.genesis.id(), changes, 2);
    for record in [&a, &b] {
        source
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record.clone())),
                &mut Entropy(0x70),
            )
            .unwrap();
    }
    let id_a = UserControlId::from_object_id(a.object_id());
    let id_b = UserControlId::from_object_id(b.object_id());
    let expected_heads = CanonicalSet::new(vec![id_a, id_b]);
    let session = recovery(&source, &bob, &link, 0x60);

    let before = audit.reads.get();
    let commits = audit.commits.get();
    assert_eq!(
        source.recovery_user_control_heads(&session, &link),
        Ok(expected_heads.clone())
    );
    assert_eq!(
        source.recovery_user_control_response(&session, &link, RecoveryUserControlRequest::Heads),
        Ok(RecoveryUserControlResponse::Heads(expected_heads))
    );
    assert_eq!(audit.reads.get(), before);

    for (id, expected) in [
        (
            bob.genesis.id(),
            RecoveryUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
        ),
        (id_a, RecoveryUserControlResponse::Control(Box::new(a))),
        (id_b, RecoveryUserControlResponse::Control(Box::new(b))),
    ] {
        assert_eq!(
            source.recovery_user_control_response(
                &session,
                &link,
                RecoveryUserControlRequest::Original(id),
            ),
            Ok(expected)
        );
    }
    assert_eq!(audit.reads.get(), before + 3);
    for unknown in [
        alice.genesis.id(),
        UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
    ] {
        assert_eq!(
            source.recovery_user_control_response(
                &session,
                &link,
                RecoveryUserControlRequest::Original(unknown),
            ),
            Ok(RecoveryUserControlResponse::Unavailable)
        );
    }
    assert_eq!(audit.reads.get(), before + 3);
    assert_eq!(audit.commits.get(), commits);

    let charlie = Actor::new(50);
    fault.set(Some(Fault::BeforeCommit));
    assert!(
        source
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(charlie.genesis.clone()),
                    expected_user: charlie.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0x75)
            )
            .is_err()
    );
    assert_eq!(
        source.recovery_user_control_heads(&session, &link),
        Err(IntentError::RecoveryRequired)
    );
    assert_eq!(
        source.recovery_user_control_response(&session, &link, RecoveryUserControlRequest::Heads),
        Err(IntentError::RecoveryRequired)
    );
    assert_eq!(audit.reads.get(), before + 3);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_bootstrap_round_establishes_anchor_rejects_conflicting_ancestors_and_preserves_user_setup_invariant()
 {
    use resource_service::{ReplicaUserControlRoundInput, ReplicaUserControlStep};

    let bob = Actor::new(30);
    let binding = RecoveryMaterialBinding {
        user: bob.subject.user,
        profile: IDENTITY_PROFILE,
        public_key: bob.root.recovery_public_key(),
    };
    let check = RecoveryMaterialCheck::new(binding, &mut Entropy(0x50)).unwrap();
    let material = bob.root.verify_recovery_material(&check).unwrap();
    let link = connection();

    let mut session = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0x51),
    )
    .unwrap();
    // Empty seeds must never silently complete an uninitialized identity.
    let discovery = session
        .begin_recovery_user_control_discovery(&material, &link)
        .unwrap();
    assert!(matches!(
        session.start_recovery_user_control_round(discovery, &link, &CanonicalSet::new(vec![])),
        Err(IntentError::Rule(RuleError::InvalidChange))
    ));

    // Conflicting second genesis under a forked second head must be rejected before any commit.
    let other_dev = DeviceSigningKey::generate(&mut Entropy(0x80)).unwrap();
    let other_mgr = ManagementSigningKey::generate(
        resource_types::control::ControlScope::User(bob.subject.user),
        &mut Entropy(0x81),
    )
    .unwrap();
    let other_sub = Subject {
        user: bob.subject.user,
        device: other_dev.device_id(),
    };
    let alt_genesis = UserGenesis::sign(
        IDENTITY_PROFILE,
        DeviceRegistration::sign(
            bob.subject.user,
            EndpointId::from_bytes([0x82; 32]),
            [0x83; 32],
            &other_dev,
        )
        .unwrap(),
        Appointment::new(0, other_sub, &other_mgr).unwrap(),
        bob.root.recovery_public_key(),
        &bob.root,
    )
    .unwrap();
    let b1_dev = DeviceSigningKey::generate(&mut Entropy(0x79)).unwrap();
    let b1 = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x7a; 32]),
                    [0x7b; 32],
                    &b1_dev,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    let b2_alt_mgr = ManagementSigningKey::generate(
        resource_types::control::ControlScope::User(bob.subject.user),
        &mut Entropy(0x84),
    )
    .unwrap();
    let b2_alt_rec = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: resource_types::control::ControlScope::User(bob.subject.user),
                predecessor: alt_genesis.id(),
                term: 0,
                requester: DeviceRef {
                    subject: other_sub,
                    control: alt_genesis.id(),
                },
                nonce: IntentNonce::from_bytes([2; 32]),
                action: DeviceChanges {
                    enroll: vec![],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: Some(Appointment::new(1, other_sub, &b2_alt_mgr).unwrap()),
                },
            },
            &other_dev,
        )
        .unwrap(),
        DeviceRef {
            subject: other_sub,
            control: alt_genesis.id(),
        },
        &other_mgr,
    )
    .unwrap();
    let id_b1 = UserControlId::from_object_id(b1.object_id());
    let id_b2 = UserControlId::from_object_id(b2_alt_rec.object_id());

    let mut conflict = session
        .begin_recovery_user_control_round(&material, &link, &CanonicalSet::new(vec![id_b1, id_b2]))
        .unwrap();
    let first = match session
        .advance_recovery_user_control(&mut conflict, &link, &mut NoEntropy)
        .unwrap()
    {
        ReplicaUserControlStep::Fetch(id) => id,
        other => panic!("expected Fetch, got {other:?}"),
    };
    let (first_resp, second_id, second_resp) = if first == id_b1 {
        (
            RecoveryUserControlResponse::Control(Box::new(b1)),
            id_b2,
            RecoveryUserControlResponse::Control(Box::new(b2_alt_rec)),
        )
    } else {
        (
            RecoveryUserControlResponse::Control(Box::new(b2_alt_rec)),
            id_b1,
            RecoveryUserControlResponse::Control(Box::new(b1)),
        )
    };
    assert_eq!(
        session.supply_recovery_user_control(&mut conflict, &link, first, first_resp),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    let anchor1 = match session
        .advance_recovery_user_control(&mut conflict, &link, &mut NoEntropy)
        .unwrap()
    {
        ReplicaUserControlStep::Fetch(id) => id,
        other => panic!("expected anchor1 Fetch, got {other:?}"),
    };
    let (g1, g2) = if anchor1 == bob.genesis.id() {
        (bob.genesis.clone(), alt_genesis.clone())
    } else {
        (alt_genesis, bob.genesis.clone())
    };
    assert_eq!(
        session.supply_recovery_user_control(
            &mut conflict,
            &link,
            anchor1,
            RecoveryUserControlResponse::Genesis(Box::new(g1)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        session.advance_recovery_user_control(&mut conflict, &link, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(second_id))
    );
    assert_eq!(
        session.supply_recovery_user_control(&mut conflict, &link, second_id, second_resp),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    let anchor2 = match session
        .advance_recovery_user_control(&mut conflict, &link, &mut NoEntropy)
        .unwrap()
    {
        ReplicaUserControlStep::Fetch(id) => id,
        other => panic!("expected anchor2 Fetch, got {other:?}"),
    };
    assert_ne!(anchor1, anchor2);
    assert_eq!(
        session.supply_recovery_user_control(
            &mut conflict,
            &link,
            anchor2,
            RecoveryUserControlResponse::Genesis(Box::new(g2)),
        ),
        Err(IntentError::Rule(RuleError::InvalidChange))
    );
    assert!(
        session
            .kernel()
            .unwrap()
            .identity(bob.subject.user)
            .is_err()
    );
    drop(conflict);

    // Healthy single-anchor bootstrap leaves local user_setup_status None and grants no Caller.
    let mut round = session
        .begin_recovery_user_control_round(
            &material,
            &link,
            &CanonicalSet::new(vec![bob.genesis.id()]),
        )
        .unwrap();
    assert_eq!(
        session.advance_recovery_user_control(&mut round, &link, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(bob.genesis.id()))
    );
    assert_eq!(
        session.supply_recovery_user_control(
            &mut round,
            &link,
            bob.genesis.id(),
            RecoveryUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        session.advance_recovery_user_control(&mut round, &link, &mut Entropy(0x85)),
        Ok(ReplicaUserControlStep::Retained(bob.genesis.id()))
    );
    assert_eq!(
        session.advance_recovery_user_control(&mut round, &link, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Complete)
    );
    assert_eq!(session.user_setup_status(), Ok(None));
    assert!(session.kernel().unwrap().identity(bob.subject.user).is_ok());
    let local_device = DeviceSigningKey::generate(&mut Entropy(0x86)).unwrap();
    assert!(
        session
            .kernel()
            .unwrap()
            .authenticate(
                Subject {
                    user: bob.subject.user,
                    device: local_device.device_id(),
                },
                &local_device,
            )
            .is_err()
    );
    assert!(
        session
            .local_control_evidence(ControlEvidenceKey::User(bob.subject.user, bob.genesis.id()))
            .unwrap()
            .is_some()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn recovery_bootstrap_persists_across_sqlite_reopen_without_user_setup_state() {
    use resource_repository::SqliteRepository;
    use resource_service::{ReplicaUserControlRoundInput, ReplicaUserControlStep};

    let scratch = support::durable::Scratch::new("recovery-bootstrap-sqlite");
    let path = scratch.0.join("session.sqlite");
    let bob = Actor::new(30);
    let binding = RecoveryMaterialBinding {
        user: bob.subject.user,
        profile: IDENTITY_PROFILE,
        public_key: bob.root.recovery_public_key(),
    };
    let check = RecoveryMaterialCheck::new(binding, &mut Entropy(0x50)).unwrap();
    let material = bob.root.verify_recovery_material(&check).unwrap();
    let link = connection();

    let alt_mgr = ManagementSigningKey::generate(
        resource_types::control::ControlScope::User(bob.subject.user),
        &mut Entropy(0x55),
    )
    .unwrap();
    let mut round_session = ResourceSession::create(
        SqliteRepository::create(&path).unwrap(),
        STORE,
        store_key(),
        &mut Entropy(0x51),
    )
    .unwrap();
    let valid_b1 = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![]),
            next_manager: Some(Appointment::new(1, bob.subject, &alt_mgr).unwrap()),
        },
        2,
    );
    let valid_id = UserControlId::from_object_id(valid_b1.object_id());
    let mut round = round_session
        .begin_recovery_user_control_round(&material, &link, &CanonicalSet::new(vec![valid_id]))
        .unwrap();
    assert_eq!(
        round_session.advance_recovery_user_control(&mut round, &link, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(valid_id))
    );
    assert_eq!(
        round_session.supply_recovery_user_control(
            &mut round,
            &link,
            valid_id,
            RecoveryUserControlResponse::Control(Box::new(valid_b1)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        round_session.advance_recovery_user_control(&mut round, &link, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(bob.genesis.id()))
    );
    assert_eq!(
        round_session.supply_recovery_user_control(
            &mut round,
            &link,
            bob.genesis.id(),
            RecoveryUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        round_session.advance_recovery_user_control(&mut round, &link, &mut Entropy(0x52)),
        Ok(ReplicaUserControlStep::Retained(bob.genesis.id()))
    );
    assert_eq!(
        round_session.advance_recovery_user_control(&mut round, &link, &mut Entropy(0x53)),
        Ok(ReplicaUserControlStep::Retained(valid_id))
    );
    assert_eq!(
        round_session.advance_recovery_user_control(&mut round, &link, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Complete)
    );
    drop((round, round_session));

    let reopened = ResourceSession::open(
        SqliteRepository::open(&path).unwrap(),
        STORE,
        store_key(),
        &mut Entropy(0x54),
    )
    .unwrap();
    assert_eq!(reopened.user_setup_status(), Ok(None));
    assert_eq!(
        reopened
            .kernel()
            .unwrap()
            .identity(bob.subject.user)
            .unwrap()
            .current_control(),
        Ok(valid_id)
    );
}
