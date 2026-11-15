use resource_core::ReplicaIntake;
use resource_service::{ReplicaMetadataInput, ReplicaMetadataStep};

use super::*;

fn intake(receiver: &Receiver, target: ResourceRef) -> ReplicaIntake {
    receiver
        .session
        .kernel()
        .unwrap()
        .open_replica_intake(&receiver.device.borrow(), &receiver.connection, target)
        .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wish_metadata_binding_rejects_other_receivers_scopes_and_terminal_work_before_io() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let bob = request(&mut receiver, &fixtures, 0, ReplicaBodySelection::Full);
    let alice = local(&receiver.session, &fixtures.actors[0]);
    receiver
        .session
        .request_file_fetch(
            &alice,
            FETCH,
            intent(&fixtures, 0, ReplicaBodySelection::Full),
            &mut Entropy(0xc0),
        )
        .unwrap();
    let other = ResourceRef {
        resource: ResourceId::from_bytes([0xff; 32]),
        ..target()
    };
    let before = (receiver.audit.reads.get(), receiver.audit.commits.get());
    for (handle, scope, error) in [
        (&alice, target(), RuleError::WrongSubject),
        (&bob, other, RuleError::WrongScope),
    ] {
        let intake = intake(&receiver, scope);
        assert_eq!(intake.subject(), fixtures.actors[1].subject);
        assert!(matches!(
            receiver.session.begin_file_fetch_metadata(handle, FETCH, intake, &receiver.connection),
            Err(IntentError::Rule(actual)) if actual == error
        ));
    }
    let mut round = receiver
        .session
        .begin_file_fetch_metadata(
            &bob,
            FETCH,
            intake(&receiver, target()),
            &receiver.connection,
        )
        .unwrap();
    assert_eq!(
        receiver
            .session
            .advance_replica_metadata(&mut round, &receiver.connection, &mut NoEntropy),
        Ok(ReplicaMetadataStep::Complete)
    );
    assert_eq!(
        (receiver.audit.reads.get(), receiver.audit.commits.get()),
        before
    );
    assert_eq!(
        receiver
            .session
            .file_fetch_status(&bob, FETCH)
            .unwrap()
            .phase,
        FileFetchPhase::Pending
    );
    receiver
        .session
        .cancel_file_fetch(&bob, FETCH, &mut Entropy(0xc0))
        .unwrap();
    let before = (receiver.audit.reads.get(), receiver.audit.commits.get());
    assert!(matches!(
        receiver.session.begin_file_fetch_metadata(
            &bob,
            FETCH,
            intake(&receiver, target()),
            &receiver.connection
        ),
        Err(IntentError::InvalidFileFetch)
    ));
    let before_lock = intake(&receiver, target());
    receiver.session.lock().unwrap();
    assert!(matches!(
        receiver
            .session
            .begin_file_fetch_metadata(&bob, FETCH, before_lock, &receiver.connection),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    assert_eq!(
        (receiver.audit.reads.get(), receiver.audit.commits.get()),
        before
    );
    assert_eq!(
        (
            receiver.objects.inner.reads.get(),
            receiver.objects.inner.recoveries
        ),
        (0, 0)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wish_derives_only_its_exact_metadata_head_and_never_completes_after_causal_retention() {
    let actors = [Actor::new(10), Actor::new(30)];
    let audit = Audit::default();
    let (mut sender, mut receiver, _, _) =
        sessions(&actors[0], &actors[1], |inner| AuditedRepository {
            inner,
            audit: audit.clone(),
        });
    let mut entropy = Entropy(0x71);
    let body = body(&[b"metadata is not the body"], &mut entropy);
    let root = retain(
        &mut sender,
        &actors[0],
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let head = retain(
        &mut sender,
        &actors[0],
        vec![root.id()],
        body.content.clone(),
        &mut entropy,
    );
    let later = retain(
        &mut sender,
        &actors[0],
        vec![head.id()],
        body.content,
        &mut entropy,
    );
    let handle = local(&receiver, &actors[1]);
    let wish = FileFetchIntent {
        target: target(),
        version: head.id(),
        selection: ReplicaBodySelection::Full,
    };
    receiver
        .request_file_fetch(&handle, FETCH, wish.clone(), &mut entropy)
        .unwrap();
    let (_source, link) = connect(
        sender.kernel().unwrap(),
        &actors[0],
        receiver.kernel().unwrap(),
        &actors[1],
    );
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&link.1, &link.0, target())
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    let mut round = receiver
        .begin_file_fetch_metadata(&handle, FETCH, intake, &link.0)
        .unwrap();
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
    let mut requested = Vec::new();
    loop {
        match receiver
            .advance_replica_metadata(&mut round, &link.0, &mut entropy)
            .unwrap()
        {
            ReplicaMetadataStep::Fetch(id) => {
                requested.push(id);
                let fact = [&root, &head]
                    .into_iter()
                    .find(|fact| fact.id() == id)
                    .unwrap();
                let input = receiver
                    .supply_replica_metadata(&mut round, &link.0, id, fact.original(), &mut entropy)
                    .unwrap();
                assert_eq!(
                    input,
                    if id == head.id() {
                        ReplicaMetadataInput::WaitingDependencies
                    } else {
                        ReplicaMetadataInput::Retained
                    }
                );
            }
            ReplicaMetadataStep::Retained(id) => assert_eq!(id, head.id()),
            ReplicaMetadataStep::Complete => break,
        }
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Pending
        );
    }
    assert_eq!(requested, vec![head.id(), root.id()]);
    assert!(!requested.contains(&later.id()));
    assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
    assert_eq!(audit.commits.get() - before.1, 2);
    assert_eq!(
        receiver.file_fetch_status(&handle, FETCH).unwrap().intent,
        wish
    );
    assert_eq!(
        receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
        FileFetchPhase::Pending
    );
}
