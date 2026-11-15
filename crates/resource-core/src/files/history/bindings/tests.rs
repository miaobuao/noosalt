use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::*;

const TARGET: ResourceRef = ResourceRef {
    domain: AccessDomainId::from_bytes([1; 32]),
    resource: ResourceId::from_bytes([2; 32]),
};

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll(wait: &mut Invalidated, waker: &Waker) -> Poll<()> {
    Pin::new(wait).poll(&mut Context::from_waker(waker))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn absence_is_exact_shared_weak_and_removed_on_last_snapshot_or_first_genesis() {
    let missing = MissingBindings::default();
    let first = missing.observe(TARGET);
    let second = missing.observe(TARGET);
    let mut first_wait = first.invalidated();
    let mut late = second.invalidated();
    let wakes = Arc::<Wakes>::default();
    let waker = Waker::from(wakes.clone());
    assert!(poll(&mut first_wait, &waker).is_pending());
    assert_eq!(missing.0.0.lock().unwrap().len(), 1);
    for target in [
        ResourceRef {
            domain: AccessDomainId::from_bytes([3; 32]),
            ..TARGET
        },
        ResourceRef {
            resource: ResourceId::from_bytes([4; 32]),
            ..TARGET
        },
    ] {
        let other = missing.observe(target);
        assert_eq!(missing.0.0.lock().unwrap().len(), 2);
        missing.retained(target);
        assert!(poll(&mut other.invalidated(), &waker).is_ready());
        assert!(poll(&mut first_wait, &waker).is_pending());
    }
    drop(first);
    assert_eq!(missing.0.0.lock().unwrap().len(), 1);
    assert!(poll(&mut first_wait, &waker).is_pending());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    missing.retained(TARGET);
    assert_eq!(missing.0.0.lock().unwrap().len(), 0);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut first_wait, &waker).is_ready());
    assert!(poll(&mut late, &waker).is_ready());
    let fresh = missing.observe(TARGET);
    drop(second);
    assert_eq!(
        missing.0.0.lock().unwrap().len(),
        1,
        "old drop removed a fresh registration"
    );
    let mut fresh_wait = fresh.invalidated();
    assert!(poll(&mut fresh_wait, &waker).is_pending());
    drop(fresh);
    assert!(poll(&mut fresh_wait, &waker).is_ready());
    assert_eq!(missing.0.0.lock().unwrap().len(), 0);
    let live = missing.observe(TARGET);
    let mut on_owner_drop = live.invalidated();
    assert!(poll(&mut on_owner_drop, &waker).is_pending());
    drop(missing);
    assert!(poll(&mut on_owner_drop, &waker).is_ready());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn absence_wakeup_and_final_cancellation_callbacks_run_outside_the_registry_lock() {
    struct Reentrant(Weak<Registry>, Arc<AtomicUsize>);
    impl Reentrant {
        fn check(&self) {
            if let Some(registry) = self.0.upgrade() {
                assert!(registry.0.try_lock().is_ok());
            }
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl Wake for Reentrant {
        fn wake(self: Arc<Self>) {
            self.check();
        }
    }
    impl Drop for Reentrant {
        fn drop(&mut self) {
            self.check();
        }
    }
    for cancel in [false, true] {
        let missing = MissingBindings::default();
        let snapshot = missing.observe(TARGET);
        let mut wait = snapshot.invalidated();
        let calls = Arc::<AtomicUsize>::default();
        let waker = Waker::from(Arc::new(Reentrant(
            Arc::downgrade(&missing.0),
            calls.clone(),
        )));
        assert!(poll(&mut wait, &waker).is_pending());
        drop(waker);
        if cancel {
            drop(snapshot);
        } else {
            missing.retained(TARGET);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert!(poll(&mut wait, Waker::noop()).is_ready());
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn concurrent_last_snapshot_drop_and_same_target_observation_cannot_erase_the_new_wait() {
    let missing = MissingBindings::default();
    let old = missing.observe(TARGET);
    let barrier = std::sync::Barrier::new(2);
    let fresh = std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            drop(old);
        });
        barrier.wait();
        missing.observe(TARGET)
    });
    assert_eq!(missing.0.0.lock().unwrap().len(), 1);
    let mut wait = fresh.invalidated();
    assert!(poll(&mut wait, Waker::noop()).is_pending());
    missing.retained(TARGET);
    assert!(poll(&mut wait, Waker::noop()).is_ready());
    drop(fresh);
    assert_eq!(missing.0.0.lock().unwrap().len(), 0);
}
