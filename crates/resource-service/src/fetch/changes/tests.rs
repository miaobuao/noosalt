use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

use resource_types::{DeviceId, UserId};

use super::*;

#[derive(Default)]
struct Counter(AtomicUsize);

impl Wake for Counter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn subject(value: u8) -> Subject {
    Subject {
        user: UserId::from_bytes([value; 32]),
        device: DeviceId::from_bytes([value; 32]),
    }
}

fn poll(wait: &mut FileFetchChanged, counter: &Arc<Counter>) -> Poll<()> {
    Pin::new(wait).poll(&mut Context::from_waker(&Waker::from(counter.clone())))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn subject_changes_latch_without_retaining_registry_or_unregistering_new_waits() {
    let changes = FetchChanges::default();
    let counter = Arc::<Counter>::default();
    let mut old = changes.subscribe(subject(1));
    let mut other = changes.subscribe(subject(2));
    assert!(poll(&mut old, &counter).is_pending());
    assert!(poll(&mut other, &counter).is_pending());
    changes.changed(subject(1));
    let mut fresh = changes.subscribe(subject(1));
    assert!(poll(&mut old, &counter).is_ready());
    assert!(poll(&mut fresh, &counter).is_pending());
    assert!(poll(&mut other, &counter).is_pending());
    drop(old);
    assert_eq!(changes.0.lock().unwrap().get(&subject(1)).unwrap().len(), 1);
    assert_eq!(counter.0.load(Ordering::Relaxed), 1);
    let mut before_poll = changes.subscribe(subject(1));
    changes.changed(subject(1));
    assert!(poll(&mut fresh, &counter).is_ready());
    assert!(poll(&mut before_poll, &counter).is_ready());
    assert_eq!(counter.0.load(Ordering::Relaxed), 2);
    let cancelled = changes.subscribe(subject(3));
    drop(cancelled);
    assert_eq!(changes.0.lock().unwrap().len(), 1);
    drop(changes);
    assert_eq!(counter.0.load(Ordering::Relaxed), 3);
    assert!(poll(&mut other, &counter).is_ready());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn notification_callbacks_do_not_hold_the_subject_registry_or_notification_lock() {
    struct Reentrant {
        registry: Weak<Registry>,
        notification: Weak<Notification>,
        calls: Arc<AtomicUsize>,
    }
    impl Reentrant {
        fn check(&self) {
            if let Some(registry) = self.registry.upgrade() {
                assert!(registry.try_lock().is_ok());
            }
            if let Some(notification) = self.notification.upgrade() {
                assert!(notification.is_unlocked());
            }
            self.calls.fetch_add(1, Ordering::Relaxed);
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
    let changes = FetchChanges::default();
    let mut wait = changes.subscribe(subject(1));
    let calls = Arc::<AtomicUsize>::default();
    let waker = Waker::from(Arc::new(Reentrant {
        registry: Arc::downgrade(&changes.0),
        notification: Arc::downgrade(&wait.notification),
        calls: calls.clone(),
    }));
    assert!(
        Pin::new(&mut wait)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    // Replacement drops the last old waker outside both locks.
    assert!(
        Pin::new(&mut wait)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let waker = Waker::from(Arc::new(Reentrant {
        registry: Arc::downgrade(&changes.0),
        notification: Arc::downgrade(&wait.notification),
        calls: calls.clone(),
    }));
    assert!(
        Pin::new(&mut wait)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(waker);
    changes.changed(subject(1));
    assert_eq!(calls.load(Ordering::Relaxed), 3);
}
