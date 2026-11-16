use resource_core::identity::DeviceRegistration;
use resource_core::replication::ReplicaUserControlResponse;
use resource_types::replication::ReplicaUserControlRequest;

use super::*;

#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/conformance.rs"]
mod conformance;
#[path = "control_evidence/intake.rs"]
mod intake;
#[path = "control_evidence/recovery.rs"]
mod recovery;
#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/round_conformance.rs"]
mod round_conformance;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_devices_only_receive_their_own_user_originals_without_domain_membership() {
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
    let device = DeviceSigningKey::generate(&mut Entropy(0x60)).unwrap();
    let enrollment = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x61; 32]),
                    [0x62; 32],
                    &device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    let control = UserControlId::from_object_id(enrollment.object_id());
    source
        .apply_control(
            ControlTransition::ObserveUser(Box::new(enrollment.clone())),
            &mut Entropy(0x70),
        )
        .unwrap();
    assert_eq!(
        source
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
    let (mut out, _reverse) = connect(
        source.kernel().unwrap(),
        &alice,
        source.kernel().unwrap(),
        &bob,
    );
    audit.reads.set(0);
    let commits = audit.commits.get();
    assert_eq!(
        source.replica_user_control_head(&out.1, &out.0),
        Ok(control)
    );
    assert_eq!(
        source.replica_user_control_response(&out.1, &out.0, ReplicaUserControlRequest::Head),
        Ok(ReplicaUserControlResponse::Head(control))
    );
    assert_eq!(audit.reads.get(), 0);
    for (id, expected) in [
        (
            bob.genesis.id(),
            ReplicaUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
        ),
        (
            control,
            ReplicaUserControlResponse::Control(Box::new(enrollment)),
        ),
    ] {
        assert_eq!(
            source.replica_user_control_response(
                &out.1,
                &out.0,
                ReplicaUserControlRequest::Original(id),
            ),
            Ok(expected)
        );
    }
    assert_eq!(audit.reads.get(), 2);
    assert_eq!(
        source.replica_user_control_response(
            &out.1,
            &out.0,
            ReplicaUserControlRequest::Original(UserControlId::from_object_id(
                ObjectId::from_bytes([0xff; 32]),
            )),
        ),
        Ok(ReplicaUserControlResponse::Unavailable)
    );
    assert_eq!(audit.reads.get(), 2);
    for (user, id) in [
        (alice.subject.user, alice.genesis.id()),
        (UserId::from_bytes([0xff; 32]), bob.genesis.id()),
        (
            bob.subject.user,
            UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
        ),
    ] {
        assert_eq!(
            source.replica_user_control(&out.1, &out.0, user, id),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        );
    }
    assert_eq!(audit.reads.get(), 2);
    source
        .check_replica_user_control(&out.1, &out.0, bob.subject.user, control)
        .unwrap();
    assert_eq!(audit.reads.get(), 2);
    out.1.close();
    assert_eq!(
        source.replica_user_control_head(&out.1, &out.0),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(
        source.replica_user_control(&out.1, &out.0, bob.subject.user, control),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(audit.reads.get(), 2);
    assert_eq!(audit.commits.get(), commits);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn user_original_io_rechecks_transport_and_uncertain_storage_blocks_even_live_sessions() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for close_during_read in [true, false] {
        let fault = Rc::new(Cell::new(None));
        let audit = Audit::default();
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
        let (out, _reverse) = connect(
            source.kernel().unwrap(),
            &alice,
            source.kernel().unwrap(),
            &bob,
        );
        let before = audit.reads.get();
        if close_during_read {
            let guard = out.0.close_on_drop();
            *audit.on_read.borrow_mut() = Some(Box::new(move || drop(guard)));
            assert_eq!(
                source.replica_user_control_response(
                    &out.1,
                    &out.0,
                    ReplicaUserControlRequest::Original(bob.genesis.id())
                ),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(audit.reads.get(), before + 1);
        } else {
            // A change to an unrelated identity leaves this device session
            // live, but a failed original transaction still closes service IO.
            let charlie = Actor::new(50);
            fault.set(Some(Fault::BeforeCommit));
            assert_eq!(
                source.apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(charlie.genesis.clone()),
                        expected_user: charlie.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x70)
                ),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            );
            assert_eq!(
                source.replica_user_control(&out.1, &out.0, bob.subject.user, bob.genesis.id()),
                Err(IntentError::RecoveryRequired)
            );
            assert_eq!(audit.reads.get(), before);
            assert_eq!(
                source.replica_user_control_head(&out.1, &out.0),
                Err(IntentError::RecoveryRequired)
            );
            assert_eq!(
                source.replica_user_control_response(
                    &out.1,
                    &out.0,
                    ReplicaUserControlRequest::Original(bob.genesis.id())
                ),
                Err(IntentError::RecoveryRequired)
            );
            assert_eq!(audit.reads.get(), before);
            source.recover(&mut Entropy(0x80)).unwrap();
            let before = audit.reads.get();
            assert_eq!(
                source.replica_user_control(&out.1, &out.0, bob.subject.user, bob.genesis.id()),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(audit.reads.get(), before);
        }
    }
}
