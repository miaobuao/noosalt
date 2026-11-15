use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Wake;

use super::super::BodyDemands;
use super::*;

#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll(wait: &mut ReplicaBodyWait, counter: &Arc<Counter>) -> Poll<()> {
    Pin::new(wait).poll(&mut Context::from_waker(&Waker::from(counter.clone())))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn notifications_latch_before_poll_replace_wakers_and_do_not_claim_or_own_work() {
    let demands = BodyDemands::default();
    let id = ObjectId::from_bytes([3; 32]);
    let mut first = demands.subscribe(id);
    let mut second = demands.subscribe(id);
    let transfer = first.claim().unwrap();
    let mut wait = second.wait();
    assert_eq!(wait.object_id(), id);
    let old = Arc::<Counter>::default();
    let current = Arc::<Counter>::default();
    assert!(poll(&mut wait, &old).is_pending());
    assert!(poll(&mut wait, &current).is_pending());
    demands.published(id);
    assert_eq!(old.0.load(Ordering::Relaxed), 0);
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut wait, &current).is_ready());
    assert!(transfer.is_needed());
    assert!(
        second.claim().is_none(),
        "a notification released the transfer"
    );

    let mut late_registration = second.wait();
    assert!(poll(&mut late_registration, &current).is_ready());
    second.observe();
    let mut before_poll = second.wait();
    drop(transfer);
    assert!(poll(&mut before_poll, &current).is_ready());
    let transfer = second.claim().unwrap();
    first.observe();
    let mut cancelled = first.wait();
    assert!(poll(&mut cancelled, &current).is_pending());
    drop(cancelled);
    assert!(
        demands
            .0
            .lock()
            .unwrap()
            .get(&id)
            .unwrap()
            .waiting
            .is_empty()
    );
    drop(transfer);
    assert_eq!(current.0.load(Ordering::Relaxed), 1);
    let mut available = first.wait();
    assert!(poll(&mut available, &current).is_ready());
    drop((first, second));
    assert!(
        demands.0.lock().unwrap().is_empty(),
        "waits kept consumers alive"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_object_and_request_identity_isolate_wakes_and_registry_drop_notifies_every_wait() {
    let demands = BodyDemands::default();
    let [a, b] = [3, 4].map(|byte| ObjectId::from_bytes([byte; 32]));
    let first = demands.subscribe(a);
    let second = demands.subscribe(b);
    let first_transfer = first.claim().unwrap();
    let _second_transfer = second.claim().unwrap();
    let counter = Arc::<Counter>::default();
    let mut old_wait = first.wait();
    let mut other_wait = second.wait();
    assert!(poll(&mut old_wait, &counter).is_pending());
    assert!(poll(&mut other_wait, &counter).is_pending());
    demands.published(a);
    assert!(poll(&mut old_wait, &counter).is_ready());
    assert!(poll(&mut other_wait, &counter).is_pending());
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);

    drop(first);
    let fresh = demands.subscribe(a);
    let active = fresh.claim().unwrap();
    let mut fresh_wait = fresh.wait();
    assert!(poll(&mut fresh_wait, &counter).is_pending());
    drop((old_wait, first_transfer));
    assert!(fresh.claim().is_none(), "an old guard released new work");
    assert!(poll(&mut fresh_wait, &counter).is_pending());
    assert_eq!(demands.0.lock().unwrap().get(&a).unwrap().waiting.len(), 1);
    drop(demands);
    assert_eq!(counter.0.load(Ordering::Relaxed), 3);
    assert!(poll(&mut fresh_wait, &counter).is_ready());
    assert!(poll(&mut other_wait, &counter).is_ready());
    assert!(!active.is_needed());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn last_consumer_cancellation_wakes_without_a_transfer_release_or_first_poll() {
    let demands = BodyDemands::default();
    let interest = demands.subscribe(ObjectId::from_bytes([5; 32]));
    let _transfer = interest.claim().unwrap();
    let counter = Arc::<Counter>::default();
    let mut polled = interest.wait();
    let mut unpolled = interest.wait();
    assert!(poll(&mut polled, &counter).is_pending());
    drop(interest);
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut polled, &counter).is_ready());
    assert!(poll(&mut unpolled, &counter).is_ready());
    assert!(demands.0.lock().unwrap().is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wake_callbacks_can_reenter_both_notification_and_demand_state() {
    struct Reentrant {
        registry: Weak<Registry>,
        notification: Weak<Notification>,
        calls: Arc<AtomicUsize>,
    }
    impl Reentrant {
        fn check_unlocked(&self) {
            if let Some(registry) = self.registry.upgrade() {
                assert!(registry.try_lock().is_ok(), "wake holds registry lock");
            }
            if let Some(notification) = self.notification.upgrade() {
                assert!(
                    notification.0.try_lock().is_ok(),
                    "wake holds notification lock"
                );
            }
        }
    }
    impl Wake for Reentrant {
        fn wake(self: Arc<Self>) {
            self.check_unlocked();
            self.calls.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl Drop for Reentrant {
        fn drop(&mut self) {
            self.check_unlocked();
            self.calls.fetch_add(1, Ordering::Relaxed);
        }
    }
    let demands = BodyDemands::default();
    let interest = demands.subscribe(ObjectId::from_bytes([6; 32]));
    let transfer = interest.claim().unwrap();
    let mut wait = interest.wait();
    let calls = Arc::<AtomicUsize>::default();
    let registry = Arc::downgrade(&demands.0);
    let notification = Arc::downgrade(&wait.notification);
    let make_waker = || {
        Waker::from(Arc::new(Reentrant {
            registry: registry.clone(),
            notification: notification.clone(),
            calls: calls.clone(),
        }))
    };
    let waker = make_waker();
    assert!(
        Pin::new(&mut wait)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    assert!(
        Pin::new(&mut wait)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "replacement must drop the old waker"
    );
    let waker = make_waker();
    assert!(
        Pin::new(&mut wait)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    drop(transfer);
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_poll_and_release_cannot_lose_the_change() {
    let demands = BodyDemands::default();
    let interest = demands.subscribe(ObjectId::from_bytes([7; 32]));
    let counter = Arc::<Counter>::default();
    let transfer = interest.claim().unwrap();
    let mut wait = interest.wait();
    let barrier = std::sync::Barrier::new(2);
    let pending = std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            drop(transfer);
        });
        barrier.wait();
        poll(&mut wait, &counter).is_pending()
    });
    if pending {
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    }
    assert!(poll(&mut wait, &counter).is_ready());
}
