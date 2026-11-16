use resource_core::identity::UserRecovery;
use resource_service::{ControlEvidence, ControlEvidenceKey, ReplicaUserControlInput};
use resource_types::control::ControlScope;

use super::*;

fn enrollment(
    actor: &Actor,
    predecessor: UserControlId,
    seed: u8,
) -> resource_core::ControlRecord<DeviceChanges> {
    let device = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
    user_record(
        actor,
        predecessor,
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    actor.subject.user,
                    EndpointId::from_bytes([seed; 32]),
                    [seed; 32],
                    &device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        seed,
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_own_user_updates_commit_once_and_end_the_original_session() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (source, _) = setup(&[&alice, &bob]);
    let (mut receiver, _) = setup_repository(
        AuditedRepository {
            inner: TestRepository::default(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let record = enrollment(&bob, bob.genesis.id(), 0x60);
    let id = UserControlId::from_object_id(record.object_id());
    let manager =
        ManagementSigningKey::generate(ControlScope::User(bob.subject.user), &mut Entropy(0x61))
            .unwrap();
    let recovery = UserRecovery::sign(
        CanonicalSet::new(vec![id]),
        id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![]),
            next_manager: Some(Appointment::new(1, bob.subject, &manager).unwrap()),
        },
        IntentNonce::from_bytes([0x62; 32]),
        &bob.root,
    )
    .unwrap();
    let recovered = recovery.id();
    for (id, response, expected) in [
        (
            id,
            ReplicaUserControlResponse::Control(Box::new(record.clone())),
            ControlEvidence::UserControl(Box::new(record)),
        ),
        (
            recovered,
            ReplicaUserControlResponse::Recovery(Box::new(recovery.clone())),
            ControlEvidence::UserRecovery(Box::new(recovery)),
        ),
    ] {
        let (_, incoming) = connect(
            source.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let mut invalidated = Box::pin(incoming.1.invalidated());
        let commits = audit.commits.get();
        assert_eq!(
            receiver.receive_replica_user_control(
                &incoming.1,
                &incoming.0,
                id,
                response.clone(),
                &mut Entropy(0x70),
            ),
            Ok(ReplicaUserControlInput::Retained)
        );
        assert_eq!(audit.commits.get(), commits + 1);
        assert!(
            std::future::Future::poll(
                invalidated.as_mut(),
                &mut std::task::Context::from_waker(std::task::Waker::noop())
            )
            .is_ready()
        );
        assert_eq!(
            receiver.receive_replica_user_control(
                &incoming.1,
                &incoming.0,
                id,
                response.clone(),
                &mut NoEntropy,
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(
            receiver.local_control_evidence(ControlEvidenceKey::User(bob.subject.user, id)),
            Ok(Some(expected))
        );
        let (_, fresh) = connect(
            source.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let reads = audit.reads.get();
        assert_eq!(
            receiver
                .receive_replica_user_control(&fresh.1, &fresh.0, id, response, &mut NoEntropy,),
            Ok(ReplicaUserControlInput::Retained)
        );
        assert_eq!(audit.reads.get(), reads);
        assert_eq!(audit.commits.get(), commits + 1);
    }
    let receiver = ResourceSession::open(
        receiver.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x71),
    )
    .unwrap();
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .identity(bob.subject.user)
            .unwrap()
            .current_control(),
        Ok(recovered)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn claims_never_replace_anchors_skip_dependencies_or_bypass_signature_validation() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (source, _) = setup(&[&alice, &bob]);
    let (mut receiver, _) = setup_repository(
        AuditedRepository {
            inner: TestRepository::default(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let (_, incoming) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let first = enrollment(&bob, bob.genesis.id(), 0x60);
    let first_id = UserControlId::from_object_id(first.object_id());
    let child = enrollment(&bob, first_id, 0x61);
    let child_id = UserControlId::from_object_id(child.object_id());
    let mut invalid = first.clone();
    invalid.signature = Ed25519Signature::from_bytes([0; 64]);
    let invalid_id = UserControlId::from_object_id(invalid.object_id());
    let mut replacement = bob.genesis.clone();
    replacement.profile = IdentityProfileId::from_bytes([0xff; 32]);
    let replacement_id = replacement.id();
    let reads = audit.reads.get();
    let commits = audit.commits.get();
    for (id, response) in [
        (
            alice.genesis.id(),
            ReplicaUserControlResponse::Genesis(Box::new(alice.genesis.clone())),
        ),
        (first_id, ReplicaUserControlResponse::Head(first_id)),
        (
            bob.genesis.id(),
            ReplicaUserControlResponse::Control(Box::new(first.clone())),
        ),
    ] {
        assert_eq!(
            receiver.receive_replica_user_control(
                &incoming.1,
                &incoming.0,
                id,
                response,
                &mut NoEntropy,
            ),
            Err(IntentError::Rule(RuleError::WrongScope))
        );
    }
    assert_eq!(
        receiver.receive_replica_user_control(
            &incoming.1,
            &incoming.0,
            replacement_id,
            ReplicaUserControlResponse::Genesis(Box::new(replacement)),
            &mut NoEntropy,
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    assert_eq!(
        receiver.receive_replica_user_control(
            &incoming.1,
            &incoming.0,
            child_id,
            ReplicaUserControlResponse::Control(Box::new(child)),
            &mut NoEntropy,
        ),
        Err(IntentError::Rule(RuleError::MissingControl(
            first_id.object_id()
        )))
    );
    assert!(
        receiver
            .receive_replica_user_control(
                &incoming.1,
                &incoming.0,
                invalid_id,
                ReplicaUserControlResponse::Control(Box::new(invalid)),
                &mut NoEntropy,
            )
            .is_err()
    );
    for (id, response, expected) in [
        (
            first_id,
            ReplicaUserControlResponse::Unavailable,
            ReplicaUserControlInput::Unavailable,
        ),
        (
            bob.genesis.id(),
            ReplicaUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
            ReplicaUserControlInput::Retained,
        ),
    ] {
        assert_eq!(
            receiver.receive_replica_user_control(
                &incoming.1,
                &incoming.0,
                id,
                response,
                &mut NoEntropy,
            ),
            Ok(expected)
        );
    }
    assert_eq!(audit.reads.get(), reads);
    assert_eq!(audit.commits.get(), commits);
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .identity(bob.subject.user)
            .unwrap()
            .current_control(),
        Ok(bob.genesis.id())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_control_commits_require_recovery_and_fresh_authentication() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (source, _) = setup(&[&alice, &bob]);
    for committed in [false, true] {
        let fault = Rc::new(Cell::new(None));
        let (mut receiver, _) = setup_repository(
            FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        let (_, incoming) = connect(
            source.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let record = enrollment(&bob, bob.genesis.id(), 0x60);
        let id = UserControlId::from_object_id(record.object_id());
        let response = ReplicaUserControlResponse::Control(Box::new(record));
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert!(
            receiver
                .receive_replica_user_control(
                    &incoming.1,
                    &incoming.0,
                    id,
                    response.clone(),
                    &mut Entropy(0x70),
                )
                .is_err()
        );
        assert_eq!(
            receiver.receive_replica_user_control(
                &incoming.1,
                &incoming.0,
                id,
                response.clone(),
                &mut NoEntropy,
            ),
            Err(IntentError::RecoveryRequired)
        );
        receiver.recover(&mut Entropy(0x71)).unwrap();
        // Recovery retries the verified pending control even when the first
        // commit failed before writing, preserving observed authority changes.
        assert!(
            receiver
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .has_control(id)
        );
        assert_eq!(
            receiver.receive_replica_user_control(
                &incoming.1,
                &incoming.0,
                id,
                response.clone(),
                &mut NoEntropy,
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        let (_, fresh) = connect(
            source.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        assert_eq!(
            receiver.receive_replica_user_control(
                &fresh.1,
                &fresh.0,
                id,
                response,
                &mut Entropy(0x72),
            ),
            Ok(ReplicaUserControlInput::Retained)
        );
        let receiver = ResourceSession::open(
            receiver.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x73),
        )
        .unwrap();
        assert!(
            receiver
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .has_control(id)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn causal_round_stages_and_commits_chains_with_atomic_preview_and_session_invalidation() {
    use resource_core::{ControlRecord, Request, SignedRequest};
    use resource_service::{ReplicaUserControlRoundInput, ReplicaUserControlStep};

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (source, _) = setup(&[&alice, &bob]);
    let (mut receiver, _) = setup_repository(
        AuditedRepository {
            inner: TestRepository::default(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let c1 = enrollment(&bob, bob.genesis.id(), 0x60);
    let id_c1 = UserControlId::from_object_id(c1.object_id());
    let c2 = enrollment(&bob, id_c1, 0x61);
    let id_c2 = UserControlId::from_object_id(c2.object_id());

    // Build c2_bad_term: c2-like child of c1 with bogus term=99 so stateless
    // precheck passes on c2_bad_term alone, then fails atomically when c1 arrives.
    let bad_device = DeviceSigningKey::generate(&mut Entropy(0x62)).unwrap();
    let bad_req = Request {
        scope: ControlScope::User(bob.subject.user),
        predecessor: id_c1,
        term: 99,
        requester: DeviceRef {
            subject: bob.subject,
            control: id_c1,
        },
        nonce: IntentNonce::from_bytes([0x63; 32]),
        action: DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x64; 32]),
                    [0x65; 32],
                    &bad_device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
    };
    let bad_signed = SignedRequest::sign(bad_req, &bob.device).unwrap();
    let bad_c2 = ControlRecord::sign(
        bad_signed,
        DeviceRef {
            subject: bob.subject,
            control: id_c1,
        },
        &bob.manager,
    )
    .unwrap();
    let id_bad_c2 = UserControlId::from_object_id(bad_c2.object_id());

    let (_, incoming) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let mut bad_round = receiver
        .begin_replica_user_control_round(
            &incoming.1,
            &incoming.0,
            &CanonicalSet::new(vec![id_bad_c2]),
        )
        .unwrap();
    assert_eq!(
        receiver.advance_replica_user_control(
            &mut bad_round,
            &incoming.1,
            &incoming.0,
            &mut NoEntropy
        ),
        Ok(ReplicaUserControlStep::Fetch(id_bad_c2))
    );
    assert_eq!(
        receiver.supply_replica_user_control(
            &mut bad_round,
            &incoming.1,
            &incoming.0,
            id_bad_c2,
            ReplicaUserControlResponse::Control(Box::new(bad_c2)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_replica_user_control(
            &mut bad_round,
            &incoming.1,
            &incoming.0,
            &mut NoEntropy
        ),
        Ok(ReplicaUserControlStep::Fetch(id_c1))
    );
    // Draining [c1, bad_c2] fails preview atomically; c1 is NOT committed to Kernel.
    assert!(
        receiver
            .supply_replica_user_control(
                &mut bad_round,
                &incoming.1,
                &incoming.0,
                id_c1,
                ReplicaUserControlResponse::Control(Box::new(c1.clone())),
            )
            .is_err()
    );
    assert!(
        !receiver
            .kernel()
            .unwrap()
            .identity(bob.subject.user)
            .unwrap()
            .has_control(id_c1)
    );
    drop(bad_round);

    // Dropping a Phase 1 round writes nothing to repository or kernel.
    let commits_before = audit.commits.get();
    let mut round = receiver
        .begin_replica_user_control_round(&incoming.1, &incoming.0, &CanonicalSet::new(vec![id_c2]))
        .unwrap();
    let mut inv = Box::pin(round.invalidated());
    assert_eq!(
        receiver.advance_replica_user_control(&mut round, &incoming.1, &incoming.0, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(id_c2))
    );
    assert_eq!(
        receiver.supply_replica_user_control(
            &mut round,
            &incoming.1,
            &incoming.0,
            id_c2,
            ReplicaUserControlResponse::Control(Box::new(c2)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_replica_user_control(&mut round, &incoming.1, &incoming.0, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(id_c1))
    );
    assert_eq!(
        receiver.supply_replica_user_control(
            &mut round,
            &incoming.1,
            &incoming.0,
            id_c1,
            ReplicaUserControlResponse::Control(Box::new(c1)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(audit.commits.get(), commits_before);

    // Phase 2: c1 commit ends originating DeviceSession, yet round finishes c2 -> Complete.
    let mut session_inv = Box::pin(incoming.1.invalidated());
    assert_eq!(
        receiver.advance_replica_user_control(
            &mut round,
            &incoming.1,
            &incoming.0,
            &mut Entropy(0x70)
        ),
        Ok(ReplicaUserControlStep::Retained(id_c1))
    );
    assert!(
        std::future::Future::poll(
            session_inv.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        )
        .is_ready()
    );
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .check_device_session(&incoming.1, &incoming.0),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        receiver.advance_replica_user_control(
            &mut round,
            &incoming.1,
            &incoming.0,
            &mut Entropy(0x71)
        ),
        Ok(ReplicaUserControlStep::Retained(id_c2))
    );
    assert_eq!(
        receiver.advance_replica_user_control(&mut round, &incoming.1, &incoming.0, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Complete)
    );
    assert!(
        std::future::Future::poll(
            inv.as_mut(),
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
        )
        .is_ready()
    );
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .identity(bob.subject.user)
            .unwrap()
            .current_control(),
        Ok(id_c2)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn causal_round_resumes_cleanly_across_sqlite_reopen_after_partial_phase_two_commit() {
    use resource_repository::SqliteRepository;
    use resource_service::ReplicaUserControlRoundInput;
    use resource_service::ReplicaUserControlStep;

    let scratch = support::durable::Scratch::new("user-control-round-sqlite");
    let path = scratch.0.join("session.sqlite");
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (source, _) = setup(&[&alice, &bob]);
    let (mut receiver, _) = setup_repository(
        SqliteRepository::create(&path).unwrap(),
        &[&alice, &bob],
        0xf0,
    );
    let c1 = enrollment(&bob, bob.genesis.id(), 0x60);
    let id_c1 = UserControlId::from_object_id(c1.object_id());
    let c2 = enrollment(&bob, id_c1, 0x61);
    let id_c2 = UserControlId::from_object_id(c2.object_id());

    let (_, incoming) = connect(
        source.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let mut round = receiver
        .begin_replica_user_control_round(&incoming.1, &incoming.0, &CanonicalSet::new(vec![id_c2]))
        .unwrap();
    assert_eq!(
        receiver.advance_replica_user_control(&mut round, &incoming.1, &incoming.0, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(id_c2))
    );
    assert_eq!(
        receiver.supply_replica_user_control(
            &mut round,
            &incoming.1,
            &incoming.0,
            id_c2,
            ReplicaUserControlResponse::Control(Box::new(c2.clone())),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_replica_user_control(&mut round, &incoming.1, &incoming.0, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(id_c1))
    );
    assert_eq!(
        receiver.supply_replica_user_control(
            &mut round,
            &incoming.1,
            &incoming.0,
            id_c1,
            ReplicaUserControlResponse::Control(Box::new(c1)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_replica_user_control(
            &mut round,
            &incoming.1,
            &incoming.0,
            &mut Entropy(0x70)
        ),
        Ok(ReplicaUserControlStep::Retained(id_c1))
    );
    drop((round, incoming, receiver));

    let mut reopened = ResourceSession::open(
        SqliteRepository::open(&path).unwrap(),
        STORE,
        store_key(),
        &mut Entropy(0x71),
    )
    .unwrap();
    assert_eq!(
        reopened
            .kernel()
            .unwrap()
            .identity(bob.subject.user)
            .unwrap()
            .current_control(),
        Ok(id_c1)
    );
    let (_, fresh) = connect(
        source.kernel().unwrap(),
        &alice,
        reopened.kernel().unwrap(),
        &bob,
    );
    let mut round = reopened
        .begin_replica_user_control_round(&fresh.1, &fresh.0, &CanonicalSet::new(vec![id_c2]))
        .unwrap();
    assert_eq!(
        reopened.advance_replica_user_control(&mut round, &fresh.1, &fresh.0, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Fetch(id_c2))
    );
    assert_eq!(
        reopened.supply_replica_user_control(
            &mut round,
            &fresh.1,
            &fresh.0,
            id_c2,
            ReplicaUserControlResponse::Control(Box::new(c2)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        reopened.advance_replica_user_control(&mut round, &fresh.1, &fresh.0, &mut Entropy(0x72)),
        Ok(ReplicaUserControlStep::Retained(id_c2))
    );
    assert_eq!(
        reopened.advance_replica_user_control(&mut round, &fresh.1, &fresh.0, &mut NoEntropy),
        Ok(ReplicaUserControlStep::Complete)
    );
}
