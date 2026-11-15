use super::*;

fn connection() -> AuthenticatedConnection {
    AuthenticatedConnection::new(
        EndpointId::from_bytes([1; 32]),
        EndpointId::from_bytes([2; 32]),
        SessionRole::Initiator,
    )
}

fn is_open(connection: &AuthenticatedConnection) -> bool {
    connection
        .binding
        .as_ref()
        .is_some_and(|binding| binding.is_open())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn completed_cancelled_and_unpolled_watchers_close_shared_borrows_and_never_reopen_them() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    for (polled, complete) in [(false, false), (true, false), (true, true)] {
        let connection = connection();
        let borrowed = &connection;
        let first = connection.close_on_drop();
        let second = connection.close_on_drop();
        let mut watcher = Box::pin(async move {
            let _guard = first;
            if !complete {
                std::future::pending::<()>().await;
            }
        });
        assert!(is_open(borrowed));
        if polled {
            let mut context = Context::from_waker(Waker::noop());
            assert_eq!(
                watcher.as_mut().poll(&mut context),
                if complete {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            );
        }
        assert_eq!(is_open(borrowed), !complete);
        drop(watcher);
        assert!(!is_open(borrowed));
        drop(second);
        assert!(!is_open(borrowed));
        let late = connection.close_on_drop();
        assert!(!is_open(borrowed));
        drop(late);
        assert!(!is_open(borrowed));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn watchers_own_no_connection_and_cannot_close_a_fresh_connection_with_the_same_endpoints() {
    let original = connection();
    let guard = original.close_on_drop();
    let binding = guard.binding.clone();
    drop(original);
    assert!(
        binding.upgrade().is_none(),
        "watcher kept a closed owner alive"
    );
    let mut fresh = connection();
    drop(guard);
    assert!(is_open(&fresh), "old watcher closed a new connection");
    let guard = fresh.close_on_drop();
    fresh.close();
    assert!(guard.binding.upgrade().is_none());
    let inert = fresh.close_on_drop();
    assert!(inert.binding.upgrade().is_none());
    drop((guard, inert));
    assert!(!is_open(&fresh));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn a_watcher_on_another_thread_revokes_an_immutable_observation_without_owner_locks() {
    let connection = connection();
    let guard = connection.close_on_drop();
    let borrowed = &connection;
    let barrier = std::sync::Barrier::new(2);
    assert!(is_open(borrowed));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            drop(guard);
        });
        barrier.wait();
    });
    assert!(!is_open(borrowed));
}
