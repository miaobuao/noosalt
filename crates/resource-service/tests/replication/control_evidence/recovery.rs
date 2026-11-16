use resource_core::RecoverySession;
use resource_core::replication::RecoveryUserControlResponse;
use resource_crypto::{RecoverySigner, RecoverySigningPurpose};
use resource_service::ControlEvidence;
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
