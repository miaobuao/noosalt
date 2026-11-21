use peer_workflows::{PrivateKeyBinding, ReplicaDomainSealRoundInput, ReplicaDomainSealStep};
use protocol_types::local::LocalPrivateKeyId;
use protocol_types::replication::{ReplicaDomainSealRequest, SessionRole};
use replica_kernel::ControlStatus;
use replica_kernel::DeviceSession;
use replica_kernel::replication::{AuthenticatedConnection, ReplicaDomainSealResponse};

use super::*;
use cases::test_cases;

#[cfg(target_os = "linux")]
#[path = "pending/durable.rs"]
mod durable;

#[path = "pending/validation.rs"]
mod validation;

#[derive(Clone, Default)]
struct MaterialAudit {
    reads: Rc<std::cell::RefCell<Vec<LocalRecordId>>>,
    commits: Rc<Cell<usize>>,
}

struct AuditedRepository {
    inner: TestRepository,
    audit: MaterialAudit,
}

impl Repository for AuditedRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.audit.reads.borrow_mut().push(key);
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.audit.commits.set(self.audit.commits.get() + 1);
        self.inner.commit(transaction)
    }
}

fn links(
    owner: &ResourceSession<TestRepository>,
    recipient: &ResourceSession<impl Repository>,
    alice: &Actor,
    bob: &Actor,
) -> [(AuthenticatedConnection, DeviceSession); 2] {
    let out = AuthenticatedConnection::new(
        alice.genesis.device.endpoint,
        bob.genesis.device.endpoint,
        SessionRole::Initiator,
    );
    let incoming = AuthenticatedConnection::new(
        bob.genesis.device.endpoint,
        alice.genesis.device.endpoint,
        SessionRole::Responder,
    );
    let a = owner.kernel().unwrap();
    let b = recipient.kernel().unwrap();
    let a_start = a
        .begin_device_session(
            &alice.caller(a),
            &out,
            PROFILE,
            bob.subject,
            &mut Entropy(0xa0),
        )
        .unwrap();
    let b_start = b
        .begin_device_session(
            &bob.caller(b),
            &incoming,
            PROFILE,
            alice.subject,
            &mut Entropy(0xa1),
        )
        .unwrap();
    let hello = a_start.hello().clone();
    let a_pending = a
        .prove_device_session(a_start, b_start.hello(), &alice.device)
        .unwrap();
    let b_pending = b
        .prove_device_session(b_start, &hello, &bob.device)
        .unwrap();
    let proof = a_pending.proof().clone();
    let a_session = a
        .finish_device_session(a_pending, b_pending.proof())
        .unwrap();
    let b_session = b.finish_device_session(b_pending, &proof).unwrap();
    [(out, a_session), (incoming, b_session)]
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn joining_member_receives_material_before_seals_and_reconciles_idempotently() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (fixture, owner) = fixture_with_owner(&alice, &bob, true);
    let audit = MaterialAudit::default();
    let repository = TestRepository::default();
    let (mut recipient, _) = setup_repository(
        AuditedRepository {
            inner: repository.clone(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    for transition in observations(&fixture) {
        recipient
            .apply_control(transition.clone(), &mut Entropy(0x80))
            .unwrap();
    }
    let caller = bob.caller(recipient.kernel().unwrap());
    recipient
        .cache_local_private_key(&caller, &bob.receiving, &mut Entropy(0x81))
        .unwrap();
    let authority = recipient.kernel().unwrap().authority(DOMAIN).unwrap();
    let policies = authority.selected_phase_key_policies().unwrap();
    assert_eq!(policies.len(), 2);
    assert_eq!(policies[0], fixture.policy);
    assert_eq!(
        authority.selected_history_grants().unwrap(),
        vec![fixture.grant]
    );
    assert_eq!(authority.status(), ControlStatus::WaitingSeal);
    assert_eq!(
        authority.can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );

    let first = recipient
        .reconcile_domain_materials(&caller, DOMAIN, &mut Entropy(0x82))
        .unwrap();
    assert_eq!(first.cached_phase_secrets.len(), 2);
    assert!(first.cached_phase_secrets.contains(&fixture.source));
    assert!(first.cached_domain_index.is_none());
    let private_binding = PrivateKeyBinding {
        subject: bob.subject,
        key: LocalPrivateKeyId::Receiving(bob.receiving.public_key()),
    };
    let private_record = store_key().record_id(
        STORE,
        LocalRecordPurpose::SoftwarePrivateKey,
        &private_binding.to_canonical_bytes(),
    );
    audit.reads.borrow_mut().clear();
    let commits = audit.commits.get();
    let before = repository.records.borrow().clone();
    let repeated = recipient
        .reconcile_domain_materials(&caller, DOMAIN, &mut FailAfter(0, Entropy(0x83)))
        .unwrap();
    assert_eq!(repeated.existing_phase_secrets.len(), 2);
    assert!(repeated.cached_phase_secrets.is_empty());
    assert!(!audit.reads.borrow().contains(&private_record));
    assert_eq!(audit.commits.get(), commits);
    assert_eq!(*repository.records.borrow(), before);

    let [(out, outgoing), (incoming, receiving)] = links(&owner, &recipient, &alice, &bob);
    let view = owner
        .open_replica_domain_control(&outgoing, &out, DOMAIN)
        .unwrap();
    let plan = recipient
        .seal_boundary_plan(
            DOMAIN,
            recipient
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .qualified_control()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(plan.controls().len(), 4);
    for &control in plan.controls() {
        let mut round = recipient
            .begin_replica_domain_seal_round(&receiving, &incoming, DOMAIN, control)
            .unwrap();
        loop {
            let step = recipient
                .advance_replica_domain_seal(&mut round, &receiving, &incoming, &mut Entropy(0x84))
                .unwrap();
            let request = match step {
                ReplicaDomainSealStep::FetchIndex(control) => {
                    ReplicaDomainSealRequest::Index(control)
                }
                ReplicaDomainSealStep::FetchFact { control, fact } => {
                    ReplicaDomainSealRequest::Fact { control, fact }
                }
                ReplicaDomainSealStep::Complete => break,
                _ => continue,
            };
            let response = owner
                .replica_domain_seal_response(&view, &out, request)
                .unwrap();
            assert!(!matches!(response, ReplicaDomainSealResponse::Unavailable));
            assert!(matches!(
                recipient.supply_replica_domain_seal(
                    &mut round, &receiving, &incoming, request, response,
                ),
                Ok(ReplicaDomainSealRoundInput::AcceptedIndex
                    | ReplicaDomainSealRoundInput::StagedFact)
            ));
        }
    }
    let second = recipient
        .reconcile_domain_materials(&caller, DOMAIN, &mut Entropy(0x85))
        .unwrap();
    assert_eq!(second.existing_phase_secrets.len(), 2);
    assert!(second.cached_domain_index.is_some());
    recipient.open_crypto_ready(&caller, DOMAIN).unwrap();
    audit.reads.borrow_mut().clear();
    let commits = audit.commits.get();
    let before = repository.records.borrow().clone();
    let repeated = recipient
        .reconcile_domain_materials(&caller, DOMAIN, &mut FailAfter(0, Entropy(0x86)))
        .unwrap();
    assert!(repeated.cached_phase_secrets.is_empty());
    assert_eq!(repeated.existing_phase_secrets.len(), 2);
    assert_eq!(repeated.existing_domain_index, second.cached_domain_index);
    assert!(!audit.reads.borrow().contains(&private_record));
    assert_eq!(audit.commits.get(), commits);
    assert_eq!(*repository.records.borrow(), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn reconcile_skips_stale_history_grants_after_device_update() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (fixture, mut owner) = fixture_with_owner(&alice, &bob, false);
    let (mut recipient, manager) = setup(&[&alice, &bob]);
    for transition in &fixture.transitions {
        recipient
            .apply_control(transition.clone(), &mut Entropy(0x82))
            .unwrap();
    }
    let enrolled = protocol_crypto::DeviceSigningKey::generate(&mut Entropy(0x83)).unwrap();
    let user_update = ControlTransition::ObserveUser(Box::new(user_record(
        &bob,
        bob.genesis.id(),
        replica_kernel::identity::DeviceChanges {
            enroll: vec![
                replica_kernel::identity::DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x84; 32]),
                    [0x85; 32],
                    &enrolled,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        4,
    )));
    owner
        .apply_control(user_update.clone(), &mut Entropy(0x86))
        .unwrap();
    recipient
        .apply_control(user_update, &mut Entropy(0x86))
        .unwrap();

    let alice_caller = alice.caller(owner.kernel().unwrap());
    let rotate_record = rotate(&mut owner, &alice, &manager, 0x87);
    let rotate_id = DomainControlId::from_object_id(rotate_record.object_id());
    recipient
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(rotate_record)),
            &mut Entropy(0x89),
        )
        .unwrap();
    recipient
        .finish_domain(
            DOMAIN,
            rotate_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x8a),
        )
        .unwrap();

    let grant_plan = owner
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &alice_caller,
            DOMAIN,
            fixture.policy,
            &CanonicalSet::new(vec![bob.subject.user]),
            IntentNonce::from_bytes([0x8b; 32]),
        )
        .unwrap();
    let grant = owner
        .prepare_history_key_grant_with_stored_secret(
            &alice_caller,
            &grant_plan,
            &mut Entropy(0x8c),
        )
        .unwrap();
    let grant_record = domain_record(
        owner.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        vec![],
        0x8b,
    );
    let grant_id = DomainControlId::from_object_id(grant_record.object_id());
    recipient
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(grant_record)),
            &mut Entropy(0x8d),
        )
        .unwrap();
    recipient
        .finish_domain(
            DOMAIN,
            grant_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x8e),
        )
        .unwrap();

    let bob_caller = bob.caller(recipient.kernel().unwrap());
    recipient
        .cache_local_private_key(&bob_caller, &bob.receiving, &mut Entropy(0x8f))
        .unwrap();
    let reconciled = recipient
        .reconcile_domain_materials(&bob_caller, DOMAIN, &mut Entropy(0x90))
        .unwrap();
    assert!(reconciled.cached_phase_secrets.contains(&fixture.source));
    // Additive enrollment does not retire bob's original device, so bob reconciles
    // the historical grant, the prior phase distribution, and the new phase distribution.
    assert_eq!(reconciled.cached_phase_secrets.len(), 3);
    assert!(reconciled.cached_domain_index.is_some());
    recipient.open_crypto_ready(&bob_caller, DOMAIN).unwrap();
}

fn observations(fixture: &Fixture) -> impl Iterator<Item = &ControlTransition> {
    fixture.transitions.iter().step_by(2)
}

fn reopen<R: Repository>(session: ResourceSession<R>) -> ResourceSession<R> {
    ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap()
}

fn assert_pending(session: &ResourceSession<impl Repository>, bob: &Actor, admitted: bool) {
    let kernel = session.kernel().unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    assert_eq!(authority.status(), ControlStatus::WaitingSeal);
    assert_eq!(
        authority.can_read(bob.subject.user),
        if admitted {
            Ok(())
        } else {
            Err(RuleError::NotAuthorized)
        }
    );
    assert_eq!(
        authority.can_edit(bob.subject.user),
        Err(RuleError::WaitingSeal)
    );
    assert!(matches!(
        kernel.open_key_publication(&bob.caller(kernel), DOMAIN),
        Err(RuleError::NotAuthorized | RuleError::WaitingSeal)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_replay_preserves_a_whole_pending_chain_and_rebuilds_membership_only_from_seal_completion() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let (mut session, _) = setup(&[&alice, &bob]);
    for transition in observations(&fixture) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x80))
            .unwrap();
        let checkpoint = session.kernel().unwrap().control_checkpoint();
        session = reopen(session);
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
        assert_pending(&session, &bob, false);
    }
    for transition in fixture.transitions.iter().skip(1).step_by(2) {
        let before = session.kernel().unwrap().control_checkpoint();
        if let ControlTransition::FinishDomain { control, .. } = transition
            && *control != fixture.policy
        {
            assert_eq!(
                session.apply_control(transition.clone(), &mut FailAfter(0, Entropy(0x81))),
                Err(IntentError::Rule(RuleError::WaitingSeal))
            );
            assert_eq!(session.kernel().unwrap().control_checkpoint(), before);
        }
    }
    for (index, transition) in fixture.transitions.iter().skip(1).step_by(2).enumerate() {
        session
            .apply_control(transition.clone(), &mut Entropy(0x82))
            .unwrap();
        let checkpoint = session.kernel().unwrap().control_checkpoint();
        session = reopen(session);
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
        if index < 3 {
            assert_pending(&session, &bob, index >= 1);
        }
    }
    let caller = bob.caller(session.kernel().unwrap());
    let status = session
        .cache_historical_phase_secret(
            &caller,
            DOMAIN,
            fixture.grant,
            &bob.receiving,
            &mut Entropy(0x83),
        )
        .unwrap();
    assert_eq!(status.binding, fixture.source);
    session
        .retain_history_candidate(&fixture.candidate, &mut Entropy(0x84))
        .unwrap();
    let session = reopen(session);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
}

test_cases! {
    observation_transaction_recovers_the_original_pending_chain {
        source_before: (0, false),
        source_after: (0, true),
        member_before: (1, false),
        member_after: (1, true),
        rotation_before: (2, false),
        rotation_after: (2, true),
        history_before: (3, false),
        history_after: (3, true),
    }
}

fn observation_transaction_recovers_the_original_pending_chain(index: usize, committed: bool) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let fault = Rc::new(Cell::new(None));
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository(
        FaultRepository {
            inner: repository.clone(),
            fault: fault.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let observations: Vec<_> = observations(&fixture).cloned().collect();
    for transition in &observations[..index] {
        session
            .apply_control(transition.clone(), &mut Entropy(0x80))
            .unwrap();
    }
    fault.set(Some(if committed {
        Fault::AfterCommit
    } else {
        Fault::BeforeCommit
    }));
    assert_eq!(
        session.apply_control(observations[index].clone(), &mut Entropy(0x81)),
        Err(IntentError::Repository(if committed {
            RepositoryError::OutcomeUnknown
        } else {
            RepositoryError::Unavailable
        }))
    );
    assert!(matches!(
        session.kernel(),
        Err(IntentError::RecoveryRequired)
    ));
    session.recover(&mut Entropy(0x82)).unwrap();
    assert_pending(&session, &bob, false);
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let records = repository.records.borrow().clone();
    for transition in &observations[..=index] {
        session
            .apply_control(transition.clone(), &mut FailAfter(0, Entropy(0x83)))
            .unwrap();
    }
    assert_eq!(*repository.records.borrow(), records);
    let mut session = reopen(session);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_pending(&session, &bob, false);
    for transition in observations.iter().skip(index + 1) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x84))
            .unwrap();
    }
    for transition in fixture.transitions.iter().skip(1).step_by(2) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x85))
            .unwrap();
    }
    let session = reopen(session);
    let kernel = session.kernel().unwrap();
    assert!(
        kernel
            .open_historical_phase_secret_handle(&bob.caller(kernel), DOMAIN, fixture.grant)
            .is_ok()
    );
}
