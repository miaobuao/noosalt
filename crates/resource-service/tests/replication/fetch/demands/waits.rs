use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

use resource_service::ReplicaBodyWait;

use super::*;

fn ready(wait: &mut ReplicaBodyWait) -> bool {
    Pin::new(wait)
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn only_committed_publication_or_invalidation_notifies_and_waking_does_not_accept_data() {
    let fixtures = Fixtures::new();
    let root = &fixtures.bodies[0].root;
    for scenario in 0..5 {
        let mut receiver = Receiver::new(&fixtures);
        let mut leader = receiver.round(&fixtures, false);
        let mut follower = receiver.round(&fixtures, false);
        assert!(matches!(
            receiver
                .session
                .wait_replica_body_transfer(&receiver.connection, &follower),
            Err(IntentError::Rule(RuleError::WrongScope))
        ));
        for round in [&mut leader, &mut follower] {
            assert_eq!(
                receiver.advance(round, &mut NoEntropy),
                Ok(ReplicaBodyFetchStep::Fetch(root.id()))
            );
        }
        let transfer = receiver
            .session
            .claim_replica_body_transfer(&receiver.connection, &leader)
            .unwrap()
            .unwrap();
        let io = (
            receiver.audit.reads.get(),
            receiver.audit.commits.get(),
            receiver.objects.inner.reads.get(),
            receiver.objects.inner.inner.publications.get(),
        );
        let mut wait = receiver
            .session
            .wait_replica_body_transfer(&receiver.connection, &follower)
            .unwrap();
        assert!(!ready(&mut wait));
        assert_eq!(
            (
                receiver.audit.reads.get(),
                receiver.audit.commits.get(),
                receiver.objects.inner.reads.get(),
                receiver.objects.inner.inner.publications.get()
            ),
            io
        );
        if scenario == 0 {
            // A different legitimate ingress path, not the transfer owner.
            receiver
                .session
                .cache_object(&mut receiver.objects, root, &mut Entropy(0xc1))
                .unwrap();
        } else {
            assert_eq!(
                receiver.supply(&mut leader, root.id(), root),
                Ok(ReplicaBodyInput::WaitingPublication)
            );
            assert!(!ready(&mut wait), "staging is not publication");
            let fault = if scenario % 2 == 1 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            };
            if scenario < 3 {
                receiver.objects.inner.inner.fault.set(Some(fault));
            } else {
                receiver.fault.set(Some(fault));
            }
            assert!(receiver.advance(&mut leader, &mut Entropy(0xc2)).is_err());
            assert!(
                !ready(&mut wait),
                "uncertain publication was notified as committed"
            );
            if scenario == 1 {
                assert_eq!(
                    receiver.advance(&mut leader, &mut Entropy(0xc3)),
                    Ok(ReplicaBodyFetchStep::Retained(root.id()))
                );
            } else {
                receiver.session.recover(&mut Entropy(0xc4)).unwrap();
                assert!(ready(&mut wait));
                assert!(!transfer.is_needed());
                assert!(matches!(
                    receiver.advance(&mut follower, &mut NoEntropy),
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                ));
                continue;
            }
        }
        assert!(ready(&mut wait));
        let mut late_registration = receiver
            .session
            .wait_replica_body_transfer(&receiver.connection, &follower)
            .unwrap();
        assert!(
            ready(&mut late_registration),
            "publication before registration was lost"
        );
        assert!(
            transfer.is_needed(),
            "notification released an in-flight owner"
        );
        assert!(
            receiver
                .session
                .claim_replica_body_transfer(&receiver.connection, &follower)
                .unwrap()
                .is_none()
        );
        if scenario == 0 {
            receiver
                .objects
                .inner
                .inner
                .bytes
                .borrow_mut()
                .remove(&root.id());
            assert_eq!(
                receiver.advance(&mut follower, &mut NoEntropy),
                Ok(ReplicaBodyFetchStep::Fetch(root.id()))
            );
            let mut refreshed = receiver
                .session
                .wait_replica_body_transfer(&receiver.connection, &follower)
                .unwrap();
            assert!(
                !ready(&mut refreshed),
                "old publication caused a busy wait for missing bytes"
            );
            receiver
                .session
                .cache_object(&mut receiver.objects, root, &mut NoEntropy)
                .unwrap();
            assert!(ready(&mut refreshed));
        }
        assert_eq!(
            receiver.session.finish_replica_body_fetch(
                &receiver.objects,
                &receiver.connection,
                leader
            ),
            Err(IntentError::Object(ObjectError::IncompleteValidation))
        );
        let commits = receiver.audit.commits.get();
        let publications = receiver.objects.inner.inner.publications.get();
        assert_eq!(
            receiver.advance(&mut follower, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Retained(root.id()))
        );
        assert_eq!(receiver.audit.commits.get(), commits);
        assert_eq!(
            receiver.objects.inner.inner.publications.get(),
            publications
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lock_wakes_a_borrow_free_wait_but_never_revives_its_old_round() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut round = receiver.round(&fixtures, false);
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(fixtures.bodies[0].root.id()))
    );
    let _transfer = receiver
        .session
        .claim_replica_body_transfer(&receiver.connection, &round)
        .unwrap()
        .unwrap();
    let mut wait = receiver
        .session
        .wait_replica_body_transfer(&receiver.connection, &round)
        .unwrap();
    assert!(!ready(&mut wait));
    receiver.session.lock().unwrap();
    assert!(ready(&mut wait));
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::Locked))
    );
    receiver
        .session
        .unlock(fixtures.actors[1].subject, &fixtures.actors[1].device)
        .unwrap();
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
}
