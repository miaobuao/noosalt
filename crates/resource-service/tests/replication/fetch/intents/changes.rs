use resource_service::FileFetchChanged;

use super::*;

pub(super) fn ready(wait: &mut FileFetchChanged) -> bool {
    Pin::new(wait)
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn observing_before_selection_latches_private_changes_but_not_retries_or_fifo_rotation() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let bob = local(&receiver.session, &fixtures.actors[1]);
    let alice = local(&receiver.session, &fixtures.actors[0]);
    let io = (receiver.audit.reads.get(), receiver.audit.commits.get());
    let mut changed = receiver.session.file_fetch_changed(&bob).unwrap();
    assert_eq!(receiver.session.pending_file_fetch_count(&bob).unwrap(), 0);
    assert_eq!(receiver.session.next_file_fetch(&bob).unwrap(), None);
    assert!(!ready(&mut changed));
    assert_eq!(
        (receiver.audit.reads.get(), receiver.audit.commits.get()),
        io
    );
    let wish = intent(&fixtures, 0, ReplicaBodySelection::Range(0..0));
    receiver
        .session
        .request_file_fetch(&alice, FETCH, wish.clone(), &mut Entropy(0xc0))
        .unwrap();
    assert!(!ready(&mut changed));
    // No poll is needed between the empty check and this request.
    receiver
        .session
        .request_file_fetch(&bob, FETCH, wish.clone(), &mut Entropy(0xc0))
        .unwrap();
    assert!(ready(&mut changed));
    let mut changed = receiver.session.file_fetch_changed(&bob).unwrap();
    let io = (receiver.audit.reads.get(), receiver.audit.commits.get());
    receiver
        .session
        .request_file_fetch(&bob, FETCH, wish.clone(), &mut NoEntropy)
        .unwrap();
    let mut conflict = wish.clone();
    conflict.selection = ReplicaBodySelection::Full;
    assert_eq!(
        receiver
            .session
            .request_file_fetch(&bob, FETCH, conflict, &mut NoEntropy),
        Err(IntentError::FileFetchConflict)
    );
    assert_eq!(
        receiver.session.next_file_fetch(&bob).unwrap().unwrap().id,
        FETCH
    );
    assert!(!ready(&mut changed));
    assert_eq!(
        (receiver.audit.reads.get(), receiver.audit.commits.get()),
        io
    );
    receiver
        .session
        .cancel_file_fetch(&bob, FETCH, &mut Entropy(0xc0))
        .unwrap();
    assert!(ready(&mut changed));
    let mut changed = receiver.session.file_fetch_changed(&bob).unwrap();
    receiver
        .session
        .cancel_file_fetch(&bob, FETCH, &mut NoEntropy)
        .unwrap();
    receiver
        .session
        .request_file_fetch(&bob, FETCH, wish, &mut NoEntropy)
        .unwrap();
    assert!(!ready(&mut changed));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn validated_completion_wakes_and_old_watches_end_on_lock_recover_or_session_drop() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let handle = request(
        &mut receiver,
        &fixtures,
        0,
        ReplicaBodySelection::Range(0..0),
    );
    let round = begin(&mut receiver, &fixtures, &handle, 0);
    let mut changed = receiver.session.file_fetch_changed(&handle).unwrap();
    assert!(!ready(&mut changed));
    assert_eq!(
        finish(&mut receiver, &handle, round, &mut Entropy(0xc0))
            .unwrap()
            .phase,
        FileFetchPhase::Acquired
    );
    assert!(ready(&mut changed));
    for action in 0..3 {
        let mut receiver = Receiver::new(&fixtures);
        let handle = local(&receiver.session, &fixtures.actors[1]);
        let mut polled = receiver.session.file_fetch_changed(&handle).unwrap();
        let mut unpolled = receiver.session.file_fetch_changed(&handle).unwrap();
        assert!(!ready(&mut polled));
        match action {
            0 => {
                receiver.session.lock().unwrap();
                assert!(matches!(
                    receiver.session.file_fetch_changed(&handle),
                    Err(IntentError::Rule(RuleError::Locked))
                ));
            }
            1 => {
                receiver.session.recover(&mut Entropy(0xf5)).unwrap();
                assert!(matches!(
                    receiver.session.file_fetch_changed(&handle),
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                ));
                let fresh = local(&receiver.session, &fixtures.actors[1]);
                let mut current = receiver.session.file_fetch_changed(&fresh).unwrap();
                assert!(!ready(&mut current));
            }
            _ => drop(receiver),
        }
        assert!(ready(&mut polled));
        assert!(ready(&mut unpolled));
    }
}
