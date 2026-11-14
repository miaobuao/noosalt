use resource_core::ControlStatus;

use super::*;
use cases::test_cases;

#[cfg(target_os = "linux")]
#[path = "pending/durable.rs"]
mod durable;

#[path = "pending/validation.rs"]
mod validation;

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
