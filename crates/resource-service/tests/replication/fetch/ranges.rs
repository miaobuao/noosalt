use resource_service::ReplicaBodyStream;

use super::*;

fn source<'a>(
    sender: &mut Session,
    objects: &mut CountObjects,
    link: &Link,
    version: FactId,
    key: &'a DomainIndexKey,
    selection: ReplicaBodySelection,
) -> Result<ReplicaBodyStream<'a>, IntentError> {
    let view = sender
        .kernel()?
        .open_replica_view(&link.1, &link.0, target(), &[])?;
    sender.open_replica_body(objects, view, &link.0, version, key, selection)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn nested_range_transfers_only_intersecting_objects_and_does_not_complete_the_file() {
    let mut fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut objects = CountObjects::default();
    let body = &fixtures.bodies[2];
    let selected: Vec<_> = std::iter::once(&body.root)
        .chain(&body.chunks[..2])
        .collect();
    for object in &selected {
        fixtures
            .sender
            .cache_object(&mut objects, object, &mut Entropy(0xa0))
            .unwrap();
    }
    let selection = ReplicaBodySelection::Range(1..9);
    let mut stream = source(
        &mut fixtures.sender,
        &mut objects,
        &receiver.source,
        fixtures.versions[2],
        &fixtures.key,
        selection.clone(),
    )
    .unwrap();
    let mut round = receiver.selected_round(&fixtures, 2, selection.clone());
    assert_eq!(stream.selection(), selection);
    assert_eq!(round.selection(), selection);
    let mut received = Vec::new();
    loop {
        match receiver.advance(&mut round, &mut Entropy(0xb0)).unwrap() {
            ReplicaBodyFetchStep::Fetch(id) => {
                let ReplicaBodyStep::Object(object) = fixtures
                    .sender
                    .read_replica_body(
                        &objects,
                        &receiver.source.0,
                        &mut stream,
                        ReplicaBodyRequest::Next,
                    )
                    .unwrap()
                else {
                    panic!("source omitted a selected object");
                };
                assert_eq!(object.id(), id);
                assert_eq!(
                    receiver.supply(&mut round, id, &object),
                    Ok(ReplicaBodyInput::WaitingPublication)
                );
            }
            ReplicaBodyFetchStep::Retained(id) => received.push(id),
            ReplicaBodyFetchStep::Complete => break,
        }
    }
    assert_eq!(
        received,
        selected
            .iter()
            .map(|object| object.id())
            .collect::<Vec<_>>()
    );
    assert_eq!(objects.reads.get(), 3);
    assert_eq!(
        fixtures.sender.read_replica_body(
            &objects,
            &receiver.source.0,
            &mut stream,
            ReplicaBodyRequest::Next
        ),
        Ok(ReplicaBodyStep::Complete)
    );
    for excluded in &fixtures.bodies[2].chunks[2..] {
        assert_eq!(
            receiver
                .session
                .retention()
                .unwrap()
                .object_state(excluded.id()),
            ObjectState::Missing
        );
        assert!(
            !receiver
                .objects
                .inner
                .inner
                .bytes
                .borrow()
                .contains_key(&excluded.id())
        );
        assert!(!objects.inner.bytes.borrow().contains_key(&excluded.id()));
    }
    let candidates = CanonicalSet::new(received);
    assert!(matches!(
        receiver.session.retention().unwrap().evaluate(&candidates),
        Err(RetentionError::IncompleteClosure(_))
    ));
    receiver
        .session
        .finish_replica_body_fetch(&receiver.objects, &receiver.connection, round)
        .unwrap();
    fixtures
        .sender
        .finish_replica_body(&objects, &receiver.source.0, stream)
        .unwrap();
    assert_eq!(
        receiver
            .session
            .retention()
            .unwrap()
            .evaluate(&candidates)
            .unwrap()
            .objects()
            .len(),
        3
    );

    let caller = fixtures.actors[1].caller(receiver.session.kernel().unwrap());
    let request = resource_core::FileReadRequest {
        target: target(),
        version: fixtures.versions[2],
        proofs: &[],
    };
    let mut read = receiver
        .session
        .open_file_range(&mut receiver.objects, &caller, request, &fixtures.key, 1..9)
        .unwrap();
    let mut bytes = Vec::new();
    loop {
        match receiver
            .session
            .read_file_range(&receiver.objects, &caller, &mut read)
            .unwrap()
        {
            FileReadStep::Fragment(fragment) => bytes.extend_from_slice(fragment.as_bytes()),
            FileReadStep::Progress(_) => {}
            FileReadStep::Complete => break,
        }
    }
    assert_eq!(bytes, b"elected\0");
    receiver
        .session
        .finish_file_range(&receiver.objects, &caller, read)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn empty_intervals_use_no_object_io_but_keep_session_and_namespace_fences() {
    let mut fixtures = Fixtures::new();
    for (version, offset) in [(0, 0), (1, 0), (2, 3)] {
        let mut receiver = Receiver::new(&fixtures);
        let mut objects = CountObjects::default();
        let selection = ReplicaBodySelection::Range(offset..offset);
        let generation = receiver.session.retention().unwrap().generation();
        let mut stream = source(
            &mut fixtures.sender,
            &mut objects,
            &receiver.source,
            fixtures.versions[version],
            &fixtures.key,
            selection.clone(),
        )
        .unwrap();
        let mut round = receiver.selected_round(&fixtures, version, selection.clone());
        assert_eq!(round.selection(), selection);
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Complete)
        );
        assert_eq!(
            fixtures.sender.read_replica_body(
                &objects,
                &receiver.source.0,
                &mut stream,
                ReplicaBodyRequest::Next
            ),
            Ok(ReplicaBodyStep::Complete)
        );
        let root = &fixtures.bodies[version].root;
        assert_eq!(
            receiver.supply(&mut round, root.id(), root),
            Err(IntentError::Rule(RuleError::WrongScope))
        );
        receiver.objects.inner.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Err(IntentError::InvalidStore)
        );
        receiver.objects.inner.inner.namespace = None;
        receiver.device.borrow_mut().close();
        receiver.source.1.close();
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(
            fixtures.sender.read_replica_body(
                &objects,
                &receiver.source.0,
                &mut stream,
                ReplicaBodyRequest::Next
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(
            receiver.session.finish_replica_body_fetch(
                &receiver.objects,
                &receiver.connection,
                round
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(
            fixtures
                .sender
                .finish_replica_body(&objects, &receiver.source.0, stream),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(
            receiver.session.retention().unwrap().generation(),
            generation
        );
        assert_eq!(
            (
                objects.recoveries,
                objects.reads.get(),
                receiver.objects.inner.recoveries,
                receiver.objects.inner.reads.get()
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(receiver.audit.commits.get(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_ranges_reject_before_io_and_a_full_empty_file_still_requires_its_root() {
    let mut fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut objects = CountObjects::default();
    for (start, end) in [(2, 1), (0, u64::MAX), (u64::MAX, u64::MAX)] {
        let selection = ReplicaBodySelection::Range(start..end);
        assert!(matches!(
            source(
                &mut fixtures.sender,
                &mut objects,
                &receiver.source,
                fixtures.versions[0],
                &fixtures.key,
                selection.clone()
            ),
            Err(IntentError::Object(ObjectError::InvalidRange))
        ));
        let intake = receiver.intake(&fixtures, false);
        assert!(matches!(
            receiver.session.begin_replica_body(
                &mut receiver.objects,
                intake,
                &receiver.connection,
                &fixtures.key,
                selection
            ),
            Err(IntentError::Object(ObjectError::InvalidRange))
        ));
    }
    assert_eq!(
        (objects.recoveries, receiver.objects.inner.recoveries),
        (0, 0)
    );
    let mut round = receiver.round(&fixtures, true);
    assert_eq!(round.selection(), ReplicaBodySelection::Full);
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(fixtures.bodies[1].root.id()))
    );
    assert_eq!(
        receiver
            .session
            .finish_replica_body_fetch(&receiver.objects, &receiver.connection, round),
        Err(IntentError::Object(ObjectError::IncompleteValidation))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn interrupted_range_index_recovers_only_the_original_and_cancel_releases_partial_closure() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut round = receiver.selected_round(&fixtures, 2, ReplicaBodySelection::Range(1..2));
    let root = &fixtures.bodies[2].root;
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(root.id()))
    );
    assert_eq!(
        receiver.supply(&mut round, root.id(), root),
        Ok(ReplicaBodyInput::WaitingPublication)
    );
    receiver.fault.set(Some(Fault::BeforeCommit));
    assert_eq!(
        receiver.advance(&mut round, &mut Entropy(0xa0)),
        Err(IntentError::Repository(RepositoryError::Unavailable))
    );
    receiver.session.recover(&mut Entropy(0xb0)).unwrap();
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    receiver.reconnect(&fixtures);
    let mut fresh = receiver.selected_round(&fixtures, 2, ReplicaBodySelection::Range(1..2));
    assert_eq!(
        receiver.advance(&mut fresh, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Retained(root.id()))
    );
    assert_eq!(
        receiver.advance(&mut fresh, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(
            fixtures.bodies[2].chunks[0].id()
        ))
    );
    let candidates = CanonicalSet::new(vec![root.id()]);
    assert!(matches!(
        receiver.session.retention().unwrap().evaluate(&candidates),
        Err(RetentionError::IncompleteClosure(_))
    ));
    receiver.session.cancel_replica_body_fetch(fresh).unwrap();
    assert_eq!(
        receiver
            .session
            .retention()
            .unwrap()
            .evaluate(&candidates)
            .unwrap()
            .objects()
            .len(),
        1
    );
    assert_eq!(
        receiver.session.kernel().unwrap().retained_fact_count(),
        fixtures.versions.len() as u64
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_range_crossing_repeated_chunk_positions_fetches_one_ciphertext_but_checks_both_positions() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut round = receiver.selected_round(&fixtures, 2, ReplicaBodySelection::Range(9..11));
    let body = &fixtures.bodies[2];
    for object in std::iter::once(&body.root).chain(&body.chunks[..2]) {
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(object.id()))
        );
        assert_eq!(
            receiver.supply(&mut round, object.id(), object),
            Ok(ReplicaBodyInput::WaitingPublication)
        );
        assert_eq!(
            receiver.advance(&mut round, &mut Entropy(0xa0)),
            Ok(ReplicaBodyFetchStep::Retained(object.id()))
        );
    }
    let publications = receiver.objects.inner.inner.publications.get();
    let commits = receiver.audit.commits.get();
    let reads = receiver.objects.inner.reads.get();
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Retained(body.chunks[1].id()))
    );
    assert_eq!(receiver.objects.inner.reads.get(), reads + 1);
    assert_eq!(
        receiver.objects.inner.inner.publications.get(),
        publications
    );
    assert_eq!(receiver.audit.commits.get(), commits);
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Complete)
    );
    receiver
        .session
        .finish_replica_body_fetch(&receiver.objects, &receiver.connection, round)
        .unwrap();

    let caller = fixtures.actors[1].caller(receiver.session.kernel().unwrap());
    let mut read = receiver
        .session
        .open_file_range(
            &mut receiver.objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version: fixtures.versions[2],
                proofs: &[],
            },
            &fixtures.key,
            9..11,
        )
        .unwrap();
    let mut bytes = Vec::new();
    loop {
        match receiver
            .session
            .read_file_range(&receiver.objects, &caller, &mut read)
            .unwrap()
        {
            FileReadStep::Fragment(fragment) => bytes.extend_from_slice(fragment.as_bytes()),
            FileReadStep::Progress(_) => {}
            FileReadStep::Complete => break,
        }
    }
    assert_eq!(bytes, [0xff, b's']);
    receiver
        .session
        .finish_file_range(&receiver.objects, &caller, read)
        .unwrap();
}
