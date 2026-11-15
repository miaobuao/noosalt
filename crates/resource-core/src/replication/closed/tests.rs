use std::sync::atomic::AtomicUsize;
use std::task::Wake;

use resource_types::EndpointId;
use resource_types::replication::SessionRole;

use super::super::AuthenticatedConnection;
use super::*;

fn connection() -> AuthenticatedConnection {
    AuthenticatedConnection::new(
        EndpointId::from_bytes([1; 32]),
        EndpointId::from_bytes([2; 32]),
        SessionRole::Initiator,
    )
}

#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll(closed: &mut ConnectionClosed, counter: &Arc<Counter>) -> Poll<()> {
    Pin::new(closed).poll(&mut Context::from_waker(&Waker::from(counter.clone())))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn close_latches_before_poll_replaces_wakers_and_cancelled_notifications_own_nothing() {
    let connection = connection();
    let mut first = connection.closed();
    let mut unpolled = connection.closed();
    let cancelled = connection.closed();
    let binding = connection.binding.as_ref().unwrap();
    assert_eq!(Arc::strong_count(binding), 1);
    assert_eq!(binding.closure.waiting.lock().unwrap().len(), 3);
    drop(cancelled);
    assert!(
        binding.is_open(),
        "cancelling a notification closed its owner"
    );
    assert_eq!(binding.closure.waiting.lock().unwrap().len(), 2);
    let old = Arc::<Counter>::default();
    let current = Arc::<Counter>::default();
    assert!(poll(&mut first, &old).is_pending());
    assert!(poll(&mut first, &current).is_pending());
    drop(connection.close_on_drop());
    assert_eq!(old.0.load(Ordering::Relaxed), 0);
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut first, &current).is_ready());
    assert!(poll(&mut unpolled, &current).is_ready());
    let mut late = connection.closed();
    assert!(poll(&mut late, &current).is_ready());
    assert!(binding.closure.waiting.lock().unwrap().is_empty());
    drop(connection.close_on_drop());
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn owner_drop_wakes_without_keeping_it_alive_or_affecting_a_fresh_connection() {
    fn owned_send_future(_: &(impl Future<Output = ()> + Send + 'static)) {}

    let original = connection();
    let mut old = original.closed();
    owned_send_future(&old);
    let binding = old.binding.clone();
    let counter = Arc::<Counter>::default();
    assert!(poll(&mut old, &counter).is_pending());
    drop(original);
    assert!(binding.upgrade().is_none());
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut old, &counter).is_ready());
    let mut fresh = connection();
    let mut current = fresh.closed();
    assert!(poll(&mut current, &counter).is_pending());
    drop(old);
    assert!(poll(&mut current, &counter).is_pending());
    fresh.close();
    assert!(poll(&mut current, &counter).is_ready());
    assert_eq!(counter.0.load(Ordering::Relaxed), 2);
    let mut late = fresh.closed();
    assert!(poll(&mut late, &counter).is_ready());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn waker_replacement_wake_and_cancellation_callbacks_run_outside_internal_locks() {
    struct Reentrant {
        binding: Weak<ConnectionBinding>,
        notification: Weak<Notification>,
        calls: Arc<AtomicUsize>,
    }
    impl Reentrant {
        fn check_unlocked(&self) {
            if let Some(binding) = self.binding.upgrade() {
                assert!(binding.closure.waiting.try_lock().is_ok());
            }
            if let Some(notification) = self.notification.upgrade() {
                assert!(notification.0.try_lock().is_ok());
            }
            self.calls.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl Wake for Reentrant {
        fn wake(self: Arc<Self>) {
            self.check_unlocked();
        }
    }
    impl Drop for Reentrant {
        fn drop(&mut self) {
            self.check_unlocked();
        }
    }
    for cancel in [false, true] {
        let connection = connection();
        let mut closed = connection.closed();
        let calls = Arc::<AtomicUsize>::default();
        let make_waker = || {
            Waker::from(Arc::new(Reentrant {
                binding: closed.binding.clone(),
                notification: Arc::downgrade(&closed.notification),
                calls: calls.clone(),
            }))
        };
        let first = make_waker();
        let second = make_waker();
        assert!(
            Pin::new(&mut closed)
                .poll(&mut Context::from_waker(&first))
                .is_pending()
        );
        drop(first);
        assert!(
            Pin::new(&mut closed)
                .poll(&mut Context::from_waker(&second))
                .is_pending()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        drop(second);
        if cancel {
            drop(closed);
            assert_eq!(calls.load(Ordering::Relaxed), 2);
            assert!(connection.binding.as_ref().unwrap().is_open());
        } else {
            drop(connection.close_on_drop());
            assert_eq!(calls.load(Ordering::Relaxed), 3);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_poll_and_watcher_cancellation_cannot_lose_the_close() {
    let connection = connection();
    let guard = connection.close_on_drop();
    let mut closed = connection.closed();
    let counter = Arc::<Counter>::default();
    let barrier = std::sync::Barrier::new(2);
    let pending = std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            drop(guard);
        });
        barrier.wait();
        poll(&mut closed, &counter).is_pending()
    });
    if pending {
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    }
    assert!(poll(&mut closed, &counter).is_ready());
}
