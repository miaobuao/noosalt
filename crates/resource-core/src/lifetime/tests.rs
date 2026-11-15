use std::sync::atomic::AtomicUsize;
use std::task::Wake;

use super::*;

#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll(closed: &mut Invalidated, counter: &Arc<Counter>) -> Poll<()> {
    Pin::new(closed).poll(&mut Context::from_waker(&Waker::from(counter.clone())))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn close_latches_before_poll_replaces_wakers_and_cancelled_notifications_own_nothing() {
    let owner = Lifetime::default();
    let mut first = owner.closed();
    let mut unpolled = owner.closed();
    let cancelled = owner.closed();
    let binding = &owner.0.0;
    assert_eq!(Arc::strong_count(binding), 1);
    assert_eq!(binding.waiting.lock().unwrap().len(), 3);
    drop(cancelled);
    assert!(
        binding.is_open(),
        "cancelling a notification closed its owner"
    );
    assert_eq!(binding.waiting.lock().unwrap().len(), 2);
    let old = Arc::<Counter>::default();
    let current = Arc::<Counter>::default();
    assert!(poll(&mut first, &old).is_pending());
    assert!(poll(&mut first, &current).is_pending());
    owner.close();
    assert_eq!(old.0.load(Ordering::Relaxed), 0);
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut first, &current).is_ready());
    assert!(poll(&mut unpolled, &current).is_ready());
    let mut late = owner.closed();
    assert!(poll(&mut late, &current).is_ready());
    assert!(binding.waiting.lock().unwrap().is_empty());
    owner.close();
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn owner_drop_wakes_without_keeping_it_alive_or_affecting_a_fresh_owner() {
    fn owned_send_future(_: &(impl Future<Output = ()> + Send + 'static)) {}

    let original = Lifetime::default();
    let mut old = original.closed();
    owned_send_future(&old);
    let binding = old.state.clone();
    let counter = Arc::<Counter>::default();
    assert!(poll(&mut old, &counter).is_pending());
    drop(original);
    assert!(binding.upgrade().is_none());
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut old, &counter).is_ready());
    let fresh = Lifetime::default();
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
        binding: Weak<State>,
        notification: Weak<Notification>,
        calls: Arc<AtomicUsize>,
    }
    impl Reentrant {
        fn check_unlocked(&self) {
            if let Some(binding) = self.binding.upgrade() {
                assert!(binding.waiting.try_lock().is_ok());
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
        let owner = Lifetime::default();
        let mut closed = owner.closed();
        let calls = Arc::<AtomicUsize>::default();
        let make_waker = || {
            Waker::from(Arc::new(Reentrant {
                binding: closed.state.clone(),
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
            assert!(owner.is_open());
        } else {
            owner.close();
            assert_eq!(calls.load(Ordering::Relaxed), 3);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_poll_and_invalidation_cannot_lose_the_close() {
    let owner = Lifetime::default();
    let guard = &owner;
    let mut closed = owner.closed();
    let counter = Arc::<Counter>::default();
    let barrier = std::sync::Barrier::new(2);
    let pending = std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            guard.close();
        });
        barrier.wait();
        poll(&mut closed, &counter).is_pending()
    });
    if pending {
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    }
    assert!(poll(&mut closed, &counter).is_ready());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn snapshots_preserve_allocation_identity_but_never_delay_the_owners_invalidation() {
    let owner = Lifetime::default();
    let snapshot = owner.revision().clone();
    let mut closed = snapshot.closed();
    let counter = Arc::<Counter>::default();
    assert!(poll(&mut closed, &counter).is_pending());
    drop(owner);
    assert_eq!(snapshot.strong_count(), 1);
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut closed, &counter).is_ready());
    assert!(poll(&mut snapshot.closed(), &counter).is_ready());
    let fresh = Lifetime::default();
    assert_ne!(&snapshot, fresh.revision());
    drop(snapshot);
    assert!(closed.state.upgrade().is_none());
    assert!(fresh.is_open());
}
