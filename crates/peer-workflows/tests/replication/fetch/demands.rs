use super::*;

#[cfg(not(target_arch = "wasm32"))]
#[path = "demands/conformance.rs"]
mod conformance;
#[path = "demands/waits.rs"]
mod waits;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cancelling_the_original_consumer_keeps_the_shared_transfer_for_a_live_waiter() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut first = receiver.round(&fixtures, false);
    let mut second = receiver.selected_round(&fixtures, 0, ReplicaBodySelection::Range(1..2));
    assert!(matches!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &first),
        Err(IntentError::Rule(RuleError::WrongScope))
    ));
    let root = &fixtures.bodies[0].root;
    for round in [&mut first, &mut second] {
        assert_eq!(
            receiver.advance(round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(root.id()))
        );
    }
    let transfer = receiver
        .session
        .claim_replica_body_transfer(&receiver.connection, &first)
        .unwrap()
        .unwrap();
    assert_eq!(transfer.object_id(), root.id());
    assert!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &second)
            .unwrap()
            .is_none()
    );
    receiver.session.cancel_replica_body_fetch(first).unwrap();
    assert!(
        transfer.is_needed(),
        "leader cancellation discarded a waiter's work"
    );
    assert!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &second)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        receiver.supply(&mut second, root.id(), root),
        Ok(ReplicaBodyInput::WaitingPublication)
    );
    assert!(matches!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &second),
        Err(IntentError::Rule(RuleError::WrongScope))
    ));
    assert!(transfer.is_needed(), "staged bytes are not publication");
    assert_eq!(
        receiver.advance(&mut second, &mut Entropy(0xa0)),
        Ok(ReplicaBodyFetchStep::Retained(root.id()))
    );
    assert!(!transfer.is_needed());

    let chunk = &fixtures.bodies[0].chunks[0];
    assert_eq!(
        receiver.advance(&mut second, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(chunk.id()))
    );
    let chunk_transfer = receiver
        .session
        .claim_replica_body_transfer(&receiver.connection, &second)
        .unwrap()
        .unwrap();
    drop(transfer);
    assert!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &second)
            .unwrap()
            .is_none()
    );
    let mut follower = receiver.round(&fixtures, false);
    assert_eq!(
        receiver.advance(&mut follower, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Retained(root.id()))
    );
    assert_eq!(
        receiver.advance(&mut follower, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(chunk.id()))
    );
    assert!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &follower)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        receiver.supply(&mut second, chunk.id(), chunk),
        Ok(ReplicaBodyInput::WaitingPublication)
    );
    assert_eq!(
        receiver.advance(&mut second, &mut Entropy(0xb0)),
        Ok(ReplicaBodyFetchStep::Retained(chunk.id()))
    );
    assert!(chunk_transfer.is_needed());
    let commits = receiver.audit.commits.get();
    let publications = receiver.objects.inner.inner.publications.get();
    assert_eq!(
        receiver.advance(&mut follower, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Retained(chunk.id()))
    );
    assert!(!chunk_transfer.is_needed());
    assert_eq!(receiver.audit.commits.get(), commits);
    assert_eq!(
        receiver.objects.inner.inner.publications.get(),
        publications
    );
    for mut round in [second, follower] {
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Complete)
        );
        receiver
            .session
            .finish_replica_body_fetch(&receiver.objects, &receiver.connection, round)
            .unwrap();
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn transfer_retry_and_scope_failures_never_hold_consumers_or_cross_session_registries() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut first = receiver.round(&fixtures, false);
    let mut second = receiver.round(&fixtures, false);
    let root = &fixtures.bodies[0].root;
    for round in [&mut first, &mut second] {
        assert_eq!(
            receiver.advance(round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(root.id()))
        );
    }
    let io = (
        receiver.audit.reads.get(),
        receiver.audit.commits.get(),
        receiver.objects.inner.reads.get(),
        receiver.objects.inner.inner.publications.get(),
    );
    let transfer = receiver
        .session
        .claim_replica_body_transfer(&receiver.connection, &first)
        .unwrap()
        .unwrap();
    drop(transfer);
    let retry = receiver
        .session
        .claim_replica_body_transfer(&receiver.connection, &second)
        .unwrap()
        .unwrap();
    assert!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &first)
            .unwrap()
            .is_none()
    );
    let wrong = AuthenticatedConnection::new(
        EndpointId::from_bytes([1; 32]),
        EndpointId::from_bytes([2; 32]),
        SessionRole::Initiator,
    );
    assert!(matches!(
        receiver.session.claim_replica_body_transfer(&wrong, &first),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));

    let mut foreign = Receiver::new(&fixtures);
    let mut foreign_round = foreign.round(&fixtures, false);
    assert!(matches!(
        foreign
            .session
            .claim_replica_body_transfer(&receiver.connection, &first),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(
        foreign.advance(&mut foreign_round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(root.id()))
    );
    let independent = foreign
        .session
        .claim_replica_body_transfer(&foreign.connection, &foreign_round)
        .unwrap()
        .unwrap();
    assert!(retry.is_needed() && independent.is_needed());
    receiver.session.cancel_replica_body_fetch(first).unwrap();
    assert!(retry.is_needed());
    drop(second);
    assert!(
        !retry.is_needed(),
        "transport retained an abandoned consumer"
    );
    assert!(independent.is_needed());
    assert_eq!(
        (
            receiver.audit.reads.get(),
            receiver.audit.commits.get(),
            receiver.objects.inner.reads.get(),
            receiver.objects.inner.inner.publications.get()
        ),
        io
    );
    foreign
        .session
        .cancel_replica_body_fetch(foreign_round)
        .unwrap();
    assert!(!independent.is_needed());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lock_recovery_and_drop_invalidate_transfers_and_same_ids_cannot_revive_old_jobs() {
    let fixtures = Fixtures::new();
    for lock in [false, true] {
        let mut receiver = Receiver::new(&fixtures);
        let mut old_round = receiver.round(&fixtures, false);
        assert_eq!(
            receiver.advance(&mut old_round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(fixtures.bodies[0].root.id()))
        );
        let old = receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &old_round)
            .unwrap()
            .unwrap();
        if lock {
            receiver.session.lock().unwrap();
        } else {
            receiver.session.recover(&mut Entropy(0xa0)).unwrap();
        }
        assert!(!old.is_needed());
        assert!(
            receiver
                .session
                .claim_replica_body_transfer(&receiver.connection, &old_round)
                .is_err()
        );
        if lock {
            receiver.session.recover(&mut Entropy(0xb0)).unwrap();
        }
        if lock {
            continue;
        }
        receiver.reconnect(&fixtures);
        let mut fresh = receiver.round(&fixtures, false);
        assert_eq!(
            receiver.advance(&mut fresh, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(fixtures.bodies[0].root.id()))
        );
        let active = receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &fresh)
            .unwrap()
            .unwrap();
        assert!(!old.is_needed());
        drop(old);
        assert!(
            receiver
                .session
                .claim_replica_body_transfer(&receiver.connection, &fresh)
                .unwrap()
                .is_none()
        );
        drop(receiver);
        assert!(!active.is_needed());
    }
}
