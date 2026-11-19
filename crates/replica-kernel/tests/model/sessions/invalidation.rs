use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};

use super::*;

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) struct Wait {
    polled: DeviceSessionInvalidated,
    unpolled: DeviceSessionInvalidated,
    wakes: Arc<Wakes>,
}

pub(super) fn ready(mut notification: DeviceSessionInvalidated) -> bool {
    Pin::new(&mut notification)
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}

impl Wait {
    pub(super) fn new(
        polled: DeviceSessionInvalidated,
        unpolled: DeviceSessionInvalidated,
    ) -> Self {
        let mut wait = Self {
            polled,
            unpolled,
            wakes: Arc::default(),
        };
        wait.check(false);
        wait
    }

    pub(super) fn check(&mut self, invalid: bool) {
        let waker = Waker::from(self.wakes.clone());
        assert_eq!(
            Pin::new(&mut self.polled)
                .poll(&mut Context::from_waker(&waker))
                .is_ready(),
            invalid,
        );
        assert_eq!(self.wakes.0.load(Ordering::Relaxed) > 0, invalid);
        if invalid {
            assert!(
                Pin::new(&mut self.unpolled)
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn notification_follows_successful_one_shot_transitions_but_cannot_keep_the_owner_alive() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (kernel, _) = setup(&[&alice, &bob]);
    let a = connection(&alice, &bob, SessionRole::Initiator);
    let b = connection(&bob, &alice, SessionRole::Responder);
    for stage in 0..3 {
        let first = start(&kernel, &alice, &bob, &a, 0x91);
        let second = start(&kernel, &bob, &alice, &b, 0x92);
        let hello = first.hello().clone();
        let mut wait = Wait::new(first.invalidated(), first.invalidated());
        // Dropping a separate notification cannot close the attempt.
        drop(first.invalidated());
        wait.check(false);
        if stage == 0 {
            drop(first);
        } else {
            let first = kernel
                .prove_device_session(first, second.hello(), &alice.device)
                .unwrap();
            wait.check(false);
            if stage == 1 {
                drop(first);
            } else {
                let second = kernel
                    .prove_device_session(second, &hello, &bob.device)
                    .unwrap();
                let first = kernel.finish_device_session(first, second.proof()).unwrap();
                wait.check(false);
                assert!(!ready(first.invalidated()));
                drop(first);
            }
        }
        wait.check(true);
        // A new attempt on the same connection gets a distinct lifetime.
        let fresh = start(&kernel, &alice, &bob, &a, 0x93);
        assert!(!ready(fresh.invalidated()));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn duplicate_and_rejected_identity_evidence_does_not_cancel_a_new_attempt() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup(&[&alice, &bob]);
    let device = DeviceSigningKey::generate(&mut Entropy(0x81)).unwrap();
    let record = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(bob.user, &device, 0x82)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        0x83,
    );
    kernel.observe_user(&record).unwrap();
    let a = connection(&alice, &bob, SessionRole::Initiator);
    let first = start(&kernel, &alice, &bob, &a, 0x91);
    let mut wait = Wait::new(first.invalidated(), first.invalidated());
    kernel.observe_user(&record).unwrap();
    wait.check(false);
    let mut bad = record.clone();
    bad.signature = Ed25519Signature::from_bytes([0; 64]);
    assert!(kernel.observe_user(&bad).is_err());
    wait.check(false);
    drop(kernel);
    wait.check(true);
}
