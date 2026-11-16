use resource_core::LocalWorkHandle;
use resource_service::{FileFetchIntent, FileFetchPhase, FileFetchRound, FileFetchStatus};

use super::*;

#[path = "intents/changes.rs"]
mod changes;
#[path = "intents/metadata.rs"]
mod metadata;
#[path = "intents/schedule.rs"]
mod schedule;

#[cfg(not(target_arch = "wasm32"))]
#[path = "intents/conformance.rs"]
mod conformance;
#[cfg(target_os = "linux")]
#[path = "intents/durable.rs"]
mod durable;

const FETCH: FileFetchId = FileFetchId::from_bytes([0xa5; 32]);

fn local(session: &ResourceSession<impl Repository>, actor: &Actor) -> LocalWorkHandle {
    let kernel = session.kernel().unwrap();
    kernel.open_local_work(&actor.caller(kernel)).unwrap()
}

fn intent(fixtures: &Fixtures, version: usize, selection: ReplicaBodySelection) -> FileFetchIntent {
    FileFetchIntent {
        target: target(),
        version: fixtures.versions[version],
        selection,
    }
}

fn request(
    receiver: &mut Receiver,
    fixtures: &Fixtures,
    version: usize,
    selection: ReplicaBodySelection,
) -> LocalWorkHandle {
    let handle = local(&receiver.session, &fixtures.actors[1]);
    receiver
        .session
        .request_file_fetch(
            &handle,
            FETCH,
            intent(fixtures, version, selection),
            &mut Entropy(0xc0),
        )
        .unwrap();
    handle
}

fn begin<'a>(
    receiver: &mut Receiver,
    fixtures: &'a Fixtures,
    handle: &LocalWorkHandle,
    version: usize,
) -> FileFetchRound<'a> {
    let intake = receiver.intake_at(fixtures, version);
    receiver
        .session
        .begin_file_fetch(
            &mut receiver.objects,
            handle,
            FETCH,
            intake,
            &receiver.connection,
            &fixtures.key,
        )
        .unwrap()
}

fn drive(
    receiver: &mut Receiver,
    fixtures: &Fixtures,
    version: usize,
    round: &mut FileFetchRound<'_>,
) {
    loop {
        match receiver
            .advance(round.round_mut(), &mut Entropy(0xc0))
            .unwrap()
        {
            ReplicaBodyFetchStep::Fetch(id) => {
                let body = &fixtures.bodies[version];
                let object = std::iter::once(&body.root)
                    .chain(&body.chunks)
                    .find(|object| object.id() == id)
                    .unwrap();
                assert_eq!(
                    receiver.supply(round.round_mut(), id, object).unwrap(),
                    ReplicaBodyInput::WaitingPublication
                );
            }
            ReplicaBodyFetchStep::Retained(_) => {}
            ReplicaBodyFetchStep::Complete => return,
        }
    }
}

fn finish(
    receiver: &mut Receiver,
    handle: &LocalWorkHandle,
    round: FileFetchRound<'_>,
    entropy: &mut impl EntropySource,
) -> Result<FileFetchStatus, IntentError> {
    receiver.session.finish_file_fetch(
        &receiver.objects,
        handle,
        &receiver.connection,
        round,
        entropy,
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn offline_wishes_are_private_immutable_and_replayed_without_pinning_or_fetch_authority() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let bob = local(&receiver.session, &fixtures.actors[1]);
    let alice = local(&receiver.session, &fixtures.actors[0]);
    let mut wish = intent(&fixtures, 0, ReplicaBodySelection::Full);
    wish.version = FactId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    let checkpoint = receiver.session.kernel().unwrap().control_checkpoint();
    let generation = receiver.session.retention().unwrap().generation();
    let status = receiver
        .session
        .request_file_fetch(&bob, FETCH, wish.clone(), &mut Entropy(0xc0))
        .unwrap();
    assert_eq!(status.phase, FileFetchPhase::Pending);
    assert_eq!(
        receiver.session.file_fetch_status(&alice, FETCH),
        Err(IntentError::UnknownFileFetch)
    );
    assert_eq!(receiver.session.file_fetches(&alice).unwrap().count(), 0);
    let commits = receiver.audit.commits.get();
    let reads = receiver.audit.reads.get();
    assert_eq!(
        receiver
            .session
            .request_file_fetch(&bob, FETCH, wish.clone(), &mut NoEntropy),
        Ok(status.clone())
    );
    for changed in [
        intent(&fixtures, 0, ReplicaBodySelection::Full),
        intent(&fixtures, 0, ReplicaBodySelection::Range(0..0)),
    ] {
        assert_eq!(
            receiver
                .session
                .request_file_fetch(&bob, FETCH, changed, &mut NoEntropy),
            Err(IntentError::FileFetchConflict)
        );
    }
    let mut malformed = wish.clone();
    malformed.selection = ReplicaBodySelection::Range(std::ops::Range { start: 2, end: 1 });
    assert_eq!(
        receiver.session.request_file_fetch(
            &bob,
            FileFetchId::from_bytes([1; 32]),
            malformed,
            &mut NoEntropy
        ),
        Err(IntentError::InvalidFileFetch)
    );
    assert_eq!(
        (receiver.audit.reads.get(), receiver.audit.commits.get()),
        (reads, commits)
    );
    assert_eq!(
        receiver.session.retention().unwrap().generation(),
        generation
    );
    assert_eq!(
        receiver.session.kernel().unwrap().control_checkpoint(),
        checkpoint
    );
    receiver.session.recover(&mut Entropy(0xf5)).unwrap();
    assert!(receiver.session.file_fetch_status(&bob, FETCH).is_err());
    let bob = local(&receiver.session, &fixtures.actors[1]);
    assert_eq!(receiver.session.file_fetch_status(&bob, FETCH), Ok(&status));
    assert_eq!(
        receiver
            .session
            .pending_file_fetches(&bob)
            .unwrap()
            .collect::<Vec<_>>(),
        vec![&status]
    );
    receiver.reconnect(&fixtures);
    let intake = receiver.intake_at(&fixtures, 0);
    let io = receiver.objects.inner.recoveries;
    assert!(matches!(
        receiver.session.begin_file_fetch(
            &mut receiver.objects,
            &bob,
            FETCH,
            intake,
            &receiver.connection,
            &fixtures.key
        ),
        Err(IntentError::Rule(RuleError::WrongScope))
    ));
    assert_eq!(receiver.objects.inner.recoveries, io);
    receiver.session.lock().unwrap();
    receiver.session.recover(&mut Entropy(0xf5)).unwrap();
    assert_eq!(
        receiver.session.file_fetch_status(&bob, FETCH),
        Err(IntentError::Rule(RuleError::Locked))
    );
    receiver
        .session
        .unlock(fixtures.actors[1].subject, &fixtures.actors[1].device)
        .unwrap();
    let fresh = local(&receiver.session, &fixtures.actors[1]);
    assert_eq!(
        receiver.session.file_fetch_status(&fresh, FETCH),
        Ok(&status)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn intake_receiver_must_be_the_exact_private_work_owner_before_object_io() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let bob = request(&mut receiver, &fixtures, 0, ReplicaBodySelection::Full);
    let alice = local(&receiver.session, &fixtures.actors[0]);
    receiver
        .session
        .request_file_fetch(
            &alice,
            FETCH,
            intent(&fixtures, 0, ReplicaBodySelection::Full),
            &mut Entropy(0xc0),
        )
        .unwrap();
    let intake = receiver.intake_at(&fixtures, 0);
    assert_eq!(intake.subject(), fixtures.actors[1].subject);
    let io = receiver.objects.inner.recoveries;
    assert!(matches!(
        receiver.session.begin_file_fetch(
            &mut receiver.objects,
            &alice,
            FETCH,
            intake,
            &receiver.connection,
            &fixtures.key
        ),
        Err(IntentError::Rule(RuleError::WrongSubject))
    ));
    assert_eq!(receiver.objects.inner.recoveries, io);
    let round = begin(&mut receiver, &fixtures, &bob, 0);
    assert_eq!(
        finish(&mut receiver, &alice, round, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::WrongSubject))
    );
    for handle in [&alice, &bob] {
        assert_eq!(
            receiver
                .session
                .file_fetch_status(handle, FETCH)
                .unwrap()
                .phase,
            FileFetchPhase::Pending
        );
    }
    cache(
        &mut receiver.session,
        &mut receiver.objects,
        &fixtures.bodies[0],
        &mut Entropy(0xc0),
    );
    let mut round = begin(&mut receiver, &fixtures, &bob, 0);
    let (_source, (connection, device)) = connect(
        fixtures.sender.kernel().unwrap(),
        &fixtures.actors[1],
        receiver.session.kernel().unwrap(),
        &fixtures.actors[0],
    );
    let kernel = receiver.session.kernel().unwrap();
    let intake = kernel
        .open_replica_intake(&device, &connection, target())
        .unwrap();
    let intake = kernel
        .open_replica_file_intake(intake, &connection, fixtures.versions[0], &[])
        .unwrap();
    // A mutable traversal borrow can replace the round. Completion must check
    // the actual intake's receiver, not a separately cached wrapper subject.
    *round.round_mut() = receiver
        .session
        .begin_replica_body(
            &mut receiver.objects,
            intake,
            &connection,
            &fixtures.key,
            ReplicaBodySelection::Full,
        )
        .unwrap();
    loop {
        match receiver
            .session
            .advance_replica_body(
                &mut receiver.objects,
                &connection,
                round.round_mut(),
                &mut NoEntropy,
            )
            .unwrap()
        {
            ReplicaBodyFetchStep::Retained(_) => {}
            ReplicaBodyFetchStep::Complete => break,
            ReplicaBodyFetchStep::Fetch(_) => panic!("owner-swap fixture was cached"),
        }
    }
    assert_eq!(
        receiver.session.finish_file_fetch(
            &receiver.objects,
            &bob,
            &connection,
            round,
            &mut NoEntropy
        ),
        Err(IntentError::Rule(RuleError::WrongSubject))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn full_range_empty_and_missing_siblings_finish_only_as_historical_cache_acquisitions() {
    let fixtures = Fixtures::new();
    for (version, selection) in [
        (0, ReplicaBodySelection::Full),
        (1, ReplicaBodySelection::Full),
        (2, ReplicaBodySelection::Range(0..1)),
        (2, ReplicaBodySelection::Range(1..1)),
    ] {
        let mut receiver = Receiver::new(&fixtures);
        let handle = request(&mut receiver, &fixtures, version, selection.clone());
        let mut round = begin(&mut receiver, &fixtures, &handle, version);
        let checkpoint = receiver.session.kernel().unwrap().control_checkpoint();
        drive(&mut receiver, &fixtures, version, &mut round);
        let status = finish(&mut receiver, &handle, round, &mut Entropy(0xc0)).unwrap();
        assert_eq!(status.phase, FileFetchPhase::Acquired);
        assert_eq!(status.intent, intent(&fixtures, version, selection.clone()));
        assert_eq!(
            receiver
                .session
                .pending_file_fetches(&handle)
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            receiver.session.kernel().unwrap().control_checkpoint(),
            checkpoint
        );
        let cached = CanonicalSet::new(
            receiver
                .objects
                .inner
                .inner
                .bytes
                .borrow()
                .keys()
                .copied()
                .collect(),
        );
        assert_eq!(
            receiver
                .session
                .plan_collection(&cached)
                .unwrap()
                .objects()
                .len(),
            cached.as_slice().len()
        );
        if selection == ReplicaBodySelection::Range(0..1) {
            assert_eq!(cached.as_slice().len(), 3);
            assert!(cached.as_slice().len() < selected(&fixtures.bodies[version]).as_slice().len());
        }
        if selection == ReplicaBodySelection::Range(1..1) {
            assert!(cached.as_slice().is_empty());
            assert_eq!(receiver.objects.inner.recoveries, 0);
        }
        let commits = receiver.audit.commits.get();
        assert_eq!(
            receiver
                .session
                .cancel_file_fetch(&handle, FETCH, &mut NoEntropy),
            Ok(status.clone())
        );
        assert_eq!(
            receiver.session.request_file_fetch(
                &handle,
                FETCH,
                status.intent.clone(),
                &mut NoEntropy
            ),
            Ok(status.clone())
        );
        assert_eq!(receiver.audit.commits.get(), commits);
        receiver.objects.inner.inner.bytes.borrow_mut().clear();
        receiver.session.recover(&mut Entropy(0xf5)).unwrap();
        let handle = local(&receiver.session, &fixtures.actors[1]);
        assert_eq!(
            receiver.session.file_fetch_status(&handle, FETCH),
            Ok(&status)
        );
        receiver.reconnect(&fixtures);
        let intake = receiver.intake_at(&fixtures, version);
        assert!(matches!(
            receiver.session.begin_file_fetch(
                &mut receiver.objects,
                &handle,
                FETCH,
                intake,
                &receiver.connection,
                &fixtures.key
            ),
            Err(IntentError::InvalidFileFetch)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn dropping_partial_ranges_keeps_the_wish_but_never_a_persistent_unknown_closure_barrier() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let handle = request(
        &mut receiver,
        &fixtures,
        2,
        ReplicaBodySelection::Range(0..1),
    );
    let mut round = begin(&mut receiver, &fixtures, &handle, 2);
    let root = &fixtures.bodies[2].root;
    assert_eq!(
        receiver.advance(round.round_mut(), &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(root.id()))
    );
    assert_eq!(
        receiver.supply(round.round_mut(), root.id(), root).unwrap(),
        ReplicaBodyInput::WaitingPublication
    );
    assert_eq!(
        receiver.advance(round.round_mut(), &mut Entropy(0xc0)),
        Ok(ReplicaBodyFetchStep::Retained(root.id()))
    );
    let selection = CanonicalSet::new(vec![root.id()]);
    assert!(matches!(
        receiver.session.plan_collection(&selection),
        Err(IntentError::Retention(RetentionError::IncompleteClosure(_)))
    ));
    drop(round);
    assert_eq!(
        receiver
            .session
            .plan_collection(&selection)
            .unwrap()
            .objects()
            .collect::<Vec<_>>(),
        vec![root.id()]
    );
    assert_eq!(
        receiver
            .session
            .file_fetch_status(&handle, FETCH)
            .unwrap()
            .phase,
        FileFetchPhase::Pending
    );
    let stale = begin(&mut receiver, &fixtures, &handle, 2);
    receiver.session.recover(&mut Entropy(0xf5)).unwrap();
    receiver.reconnect(&fixtures);
    let handle = local(&receiver.session, &fixtures.actors[1]);
    assert!(finish(&mut receiver, &handle, stale, &mut NoEntropy).is_err());
    let mut round = begin(&mut receiver, &fixtures, &handle, 2);
    drive(&mut receiver, &fixtures, 2, &mut round);
    assert_eq!(
        finish(&mut receiver, &handle, round, &mut Entropy(0xc0))
            .unwrap()
            .phase,
        FileFetchPhase::Acquired
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn early_finish_and_cancellation_do_not_complete_or_cancel_other_runtime_consumers() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let handle = request(&mut receiver, &fixtures, 0, ReplicaBodySelection::Full);
    let early = begin(&mut receiver, &fixtures, &handle, 0);
    assert!(matches!(
        finish(&mut receiver, &handle, early, &mut NoEntropy),
        Err(IntentError::Object(ObjectError::IncompleteValidation))
    ));
    let mut first = begin(&mut receiver, &fixtures, &handle, 0);
    let mut second = begin(&mut receiver, &fixtures, &handle, 0);
    let id = fixtures.bodies[0].root.id();
    for round in [&mut first, &mut second] {
        assert_eq!(
            receiver.advance(round.round_mut(), &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(id))
        );
    }
    let transfer = receiver
        .session
        .claim_replica_body_transfer(&receiver.connection, first.round())
        .unwrap()
        .unwrap();
    assert!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, second.round())
            .unwrap()
            .is_none()
    );
    let cancelled = receiver
        .session
        .cancel_file_fetch(&handle, FETCH, &mut Entropy(0xc0))
        .unwrap();
    assert_eq!(cancelled.phase, FileFetchPhase::Cancelled);
    drop(first);
    drop(transfer);
    assert!(
        receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, second.round())
            .unwrap()
            .is_some()
    );
    drive(&mut receiver, &fixtures, 0, &mut second);
    let commits = receiver.audit.commits.get();
    assert_eq!(
        finish(&mut receiver, &handle, second, &mut NoEntropy),
        Ok(cancelled.clone())
    );
    assert_eq!(receiver.audit.commits.get(), commits);
    assert_eq!(
        receiver
            .session
            .pending_file_fetches(&handle)
            .unwrap()
            .count(),
        0
    );
    assert_eq!(
        receiver
            .session
            .cancel_file_fetch(&handle, FETCH, &mut NoEntropy),
        Ok(cancelled)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn request_completion_and_cancel_journal_failures_recover_only_the_exact_original_result() {
    struct FailingEntropy {
        remaining: usize,
        inner: Entropy,
    }
    impl EntropySource for FailingEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            if self.remaining == 0 {
                return Err(EntropyUnavailable);
            }
            self.remaining -= 1;
            self.inner.fill_256_bits(output)
        }
    }
    let fixtures = Fixtures::new();
    for stage in 0..3 {
        for (after, budget) in [
            (Some(false), usize::MAX),
            (Some(true), usize::MAX),
            (None, 0),
            (None, 1),
        ] {
            let mut receiver = Receiver::new(&fixtures);
            let handle = local(&receiver.session, &fixtures.actors[1]);
            if stage != 0 {
                request(&mut receiver, &fixtures, 0, ReplicaBodySelection::Full);
            }
            let mut round = (stage == 1).then(|| begin(&mut receiver, &fixtures, &handle, 0));
            if let Some(round) = &mut round {
                drive(&mut receiver, &fixtures, 0, round);
            }
            receiver.fault.set(after.map(|after| {
                if after {
                    Fault::AfterCommit
                } else {
                    Fault::BeforeCommit
                }
            }));
            let mut entropy = FailingEntropy {
                remaining: budget,
                inner: Entropy(0xc0),
            };
            let mut changed = receiver.session.file_fetch_changed(&handle).unwrap();
            assert!(!changes::ready(&mut changed));
            let result = match stage {
                0 => receiver.session.request_file_fetch(
                    &handle,
                    FETCH,
                    intent(&fixtures, 0, ReplicaBodySelection::Full),
                    &mut entropy,
                ),
                1 => finish(&mut receiver, &handle, round.take().unwrap(), &mut entropy),
                _ => receiver
                    .session
                    .cancel_file_fetch(&handle, FETCH, &mut entropy),
            };
            assert!(matches!(
                result,
                Err(IntentError::Repository(_)
                    | IntentError::Crypto(resource_crypto::CryptoError::EntropyUnavailable))
            ));
            assert!(changes::ready(&mut changed));
            assert_eq!(
                receiver.session.file_fetch_status(&handle, FETCH),
                Err(IntentError::RecoveryRequired)
            );
            let cold = ResourceSession::open(
                receiver.repository.clone(),
                STORE,
                store_key(),
                &mut Entropy(0xf4),
            )
            .unwrap();
            let cold_handle = local(&cold, &fixtures.actors[1]);
            let expected = if after == Some(true) {
                match stage {
                    0 => Some(FileFetchPhase::Pending),
                    1 => Some(FileFetchPhase::Acquired),
                    _ => Some(FileFetchPhase::Cancelled),
                }
            } else if stage == 0 {
                None
            } else {
                Some(FileFetchPhase::Pending)
            };
            assert_eq!(
                cold.file_fetch_status(&cold_handle, FETCH)
                    .ok()
                    .map(|status| status.phase),
                expected
            );
            receiver.fault.set(Some(Fault::RecoveryBarrier));
            assert!(receiver.session.recover(&mut Entropy(0xf5)).is_err());
            receiver.session.recover(&mut Entropy(0xf5)).unwrap();
            let handle = local(&receiver.session, &fixtures.actors[1]);
            let status = receiver
                .session
                .file_fetch_status(&handle, FETCH)
                .unwrap()
                .clone();
            assert_eq!(
                status.phase,
                match stage {
                    0 => FileFetchPhase::Pending,
                    1 => FileFetchPhase::Acquired,
                    _ => FileFetchPhase::Cancelled,
                }
            );
            let commits = receiver.audit.commits.get();
            assert_eq!(
                receiver.session.request_file_fetch(
                    &handle,
                    FETCH,
                    status.intent.clone(),
                    &mut NoEntropy
                ),
                Ok(status)
            );
            assert_eq!(receiver.audit.commits.get(), commits);
        }
    }
}
