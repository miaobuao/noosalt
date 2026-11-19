use std::collections::VecDeque;

use super::*;

#[cfg(not(target_arch = "wasm32"))]
#[path = "schedule/conformance.rs"]
mod conformance;

fn id(value: u8) -> FileFetchId {
    FileFetchId::from_bytes([value; 32])
}

fn enqueue(
    receiver: &mut Receiver,
    fixtures: &Fixtures,
    handle: &LocalWorkHandle,
    id: FileFetchId,
) {
    receiver
        .session
        .request_file_fetch(
            handle,
            id,
            intent(fixtures, 0, ReplicaBodySelection::Range(0..0)),
            &mut Entropy(0xc0),
        )
        .unwrap();
}

fn next(receiver: &mut Receiver, handle: &LocalWorkHandle) -> Option<FileFetchId> {
    let io = (
        receiver.audit.reads.get(),
        receiver.audit.commits.get(),
        receiver.objects.inner.reads.get(),
        receiver.objects.inner.recoveries,
    );
    let retention = receiver.session.retention().unwrap().generation();
    let control = receiver.session.kernel().unwrap().control_checkpoint();
    assert_eq!(
        receiver.session.pending_file_fetch_count(handle).unwrap(),
        receiver
            .session
            .pending_file_fetches(handle)
            .unwrap()
            .count()
    );
    let selected = receiver
        .session
        .next_file_fetch(handle)
        .unwrap()
        .map(|status| {
            assert_eq!(status.phase, FileFetchPhase::Pending);
            status.id
        });
    assert_eq!(
        (
            receiver.audit.reads.get(),
            receiver.audit.commits.get(),
            receiver.objects.inner.reads.get(),
            receiver.objects.inner.recoveries,
        ),
        io
    );
    assert_eq!(
        receiver.session.retention().unwrap().generation(),
        retention
    );
    assert_eq!(
        receiver.session.kernel().unwrap().control_checkpoint(),
        control
    );
    selected
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fifo_selection_is_private_transient_and_removes_only_terminal_wishes() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let bob = local(&receiver.session, &fixtures.actors[1]);
    let alice = local(&receiver.session, &fixtures.actors[0]);
    assert_eq!(next(&mut receiver, &bob), None);
    for fetch in [id(3), id(2)] {
        enqueue(&mut receiver, &fixtures, &bob, fetch);
    }
    enqueue(&mut receiver, &fixtures, &alice, id(3));
    assert_eq!(next(&mut receiver, &bob), Some(id(3)));
    enqueue(&mut receiver, &fixtures, &bob, id(1));
    enqueue(&mut receiver, &fixtures, &bob, id(3));
    assert_eq!(next(&mut receiver, &bob), Some(id(2)));
    receiver
        .session
        .cancel_file_fetch(&bob, id(2), &mut Entropy(0xc0))
        .unwrap();
    for expected in [id(3), id(1), id(3)] {
        assert_eq!(next(&mut receiver, &bob), Some(expected));
    }
    enqueue(&mut receiver, &fixtures, &bob, id(0));
    let intake = receiver.intake_at(&fixtures, 0);
    let round = receiver
        .session
        .begin_file_fetch(
            &mut receiver.objects,
            &bob,
            id(1),
            intake,
            &receiver.connection,
            &fixtures.key,
        )
        .unwrap();
    assert_eq!(
        finish(&mut receiver, &bob, round, &mut Entropy(0xc0))
            .unwrap()
            .phase,
        FileFetchPhase::Acquired
    );
    for expected in [id(3), id(0), id(3)] {
        assert_eq!(next(&mut receiver, &bob), Some(expected));
    }
    assert_eq!(next(&mut receiver, &alice), Some(id(3)));
    assert_eq!(receiver.session.file_fetches(&bob).unwrap().count(), 4);
    assert_eq!(
        receiver.session.pending_file_fetches(&bob).unwrap().count(),
        2
    );

    receiver.session.lock().unwrap();
    assert!(matches!(
        receiver.session.next_file_fetch(&bob),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    assert!(matches!(
        receiver.session.pending_file_fetch_count(&bob),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    receiver.session.recover(&mut Entropy(0xf5)).unwrap();
    receiver
        .session
        .unlock(fixtures.actors[1].subject, &fixtures.actors[1].device)
        .unwrap();
    assert!(receiver.session.next_file_fetch(&bob).is_err());
    assert!(receiver.session.pending_file_fetch_count(&bob).is_err());
    let bob = local(&receiver.session, &fixtures.actors[1]);
    assert_eq!(next(&mut receiver, &bob), Some(id(3)));
    assert_eq!(next(&mut receiver, &bob), Some(id(0)));
    for fetch in [id(0), id(3)] {
        receiver
            .session
            .cancel_file_fetch(&bob, fetch, &mut Entropy(0xc0))
            .unwrap();
    }
    assert_eq!(next(&mut receiver, &bob), None);
    let alice = local(&receiver.session, &fixtures.actors[0]);
    assert_eq!(next(&mut receiver, &alice), Some(id(3)));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn incoming_lower_ids_and_pending_retries_cannot_overtake_existing_waiters() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let handle = local(&receiver.session, &fixtures.actors[1]);
    let mut expected = VecDeque::from([id(255), id(254), id(253)]);
    for fetch in &expected {
        enqueue(&mut receiver, &fixtures, &handle, *fetch);
    }
    for value in (0..32).rev() {
        let arriving = id(value);
        enqueue(&mut receiver, &fixtures, &handle, arriving);
        expected.push_back(arriving);
        let first = expected.pop_front().unwrap();
        enqueue(&mut receiver, &fixtures, &handle, first);
        assert_eq!(next(&mut receiver, &handle), Some(first));
        expected.push_back(first);
    }
    for fetch in expected {
        assert_eq!(next(&mut receiver, &handle), Some(fetch));
    }
}
