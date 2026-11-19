use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn position_hints_follow_authenticated_contexts_not_bytes_or_distinct_object_ids() {
    let mut fixtures = Fixtures::new();
    let receiver = Receiver::new(&fixtures);
    let mut objects = CountObjects::default();
    for body in &fixtures.bodies {
        cache(&mut fixtures.sender, &mut objects, body, &mut Entropy(0xa0));
    }
    let simple = &fixtures.bodies[0];
    let empty = &fixtures.bodies[1];
    let nested = &fixtures.bodies[2];
    for (version, selection, expected) in [
        (
            0,
            ReplicaBodySelection::Full,
            vec![&simple.root, &simple.chunks[0]],
        ),
        (1, ReplicaBodySelection::Full, vec![&empty.root]),
        (
            2,
            ReplicaBodySelection::Full,
            std::iter::once(&nested.root)
                .chain(&nested.chunks)
                .collect(),
        ),
        (
            2,
            ReplicaBodySelection::Range(1..2),
            vec![&nested.root, &nested.chunks[0], &nested.chunks[1]],
        ),
        (
            2,
            ReplicaBodySelection::Range(0..20),
            vec![
                &nested.root,
                &nested.chunks[0],
                &nested.chunks[1],
                &nested.chunks[1],
            ],
        ),
        (2, ReplicaBodySelection::Range(1..1), vec![]),
    ] {
        for ordinal in [expected.len().saturating_sub(1) as u64, u64::MAX] {
            let view = fixtures
                .sender
                .kernel()
                .unwrap()
                .open_replica_view(&receiver.source.1, &receiver.source.0, target(), &[])
                .unwrap();
            let mut stream = fixtures
                .sender
                .open_replica_body(
                    &mut objects,
                    view,
                    &receiver.source.0,
                    fixtures.versions[version],
                    &fixtures.key,
                    selection.clone(),
                )
                .unwrap();
            let before = objects.reads.get();
            let request = ReplicaBodyRequest::At { ordinal };
            for (position, object) in expected.iter().enumerate() {
                assert_eq!(
                    fixtures.sender.read_replica_body(
                        &objects,
                        &receiver.source.0,
                        &mut stream,
                        request
                    ),
                    Ok(if (position as u64) < ordinal {
                        ReplicaBodyStep::Skipped
                    } else {
                        ReplicaBodyStep::Object((*object).clone())
                    })
                );
                assert_eq!(objects.reads.get(), before + position as u64 + 1);
            }
            if ordinal != u64::MAX && !expected.is_empty() {
                assert_eq!(
                    fixtures.sender.read_replica_body(
                        &objects,
                        &receiver.source.0,
                        &mut stream,
                        request
                    ),
                    Err(IntentError::Rule(RuleError::WrongScope))
                );
            }
            assert_eq!(
                fixtures.sender.read_replica_body(
                    &objects,
                    &receiver.source.0,
                    &mut stream,
                    ReplicaBodyRequest::At { ordinal: u64::MAX }
                ),
                Ok(ReplicaBodyStep::Complete)
            );
            assert_eq!(objects.reads.get(), before + expected.len() as u64);
            fixtures
                .sender
                .finish_replica_body(&objects, &receiver.source.0, stream)
                .unwrap();
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_corrupt_and_failed_prefix_reads_do_not_consume_the_position_hint() {
    let mut fixtures = Fixtures::new();
    let receiver = Receiver::new(&fixtures);
    let mut objects = CountObjects::default();
    let body = &fixtures.bodies[0];
    cache(&mut fixtures.sender, &mut objects, body, &mut Entropy(0xa0));
    let view = fixtures
        .sender
        .kernel()
        .unwrap()
        .open_replica_view(&receiver.source.1, &receiver.source.0, target(), &[])
        .unwrap();
    let mut stream = fixtures
        .sender
        .open_replica_body(
            &mut objects,
            view,
            &receiver.source.0,
            fixtures.versions[0],
            &fixtures.key,
            ReplicaBodySelection::Full,
        )
        .unwrap();
    let request = ReplicaBodyRequest::At { ordinal: u64::MAX };
    for object in std::iter::once(&body.root).chain(&body.chunks) {
        let id = object.id();
        objects.inner.bytes.borrow_mut().remove(&id);
        assert_eq!(
            fixtures
                .sender
                .read_replica_body(&objects, &receiver.source.0, &mut stream, request),
            Err(IntentError::MissingFileObject(id))
        );
        objects.read_error.set(Some(RepositoryError::Unavailable));
        assert_eq!(
            fixtures
                .sender
                .read_replica_body(&objects, &receiver.source.0, &mut stream, request),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        );
        let mut corrupt = object.clone();
        corrupt.ciphertext[0] ^= 1;
        objects.inner.bytes.borrow_mut().insert(id, corrupt);
        assert!(matches!(
            fixtures
                .sender
                .read_replica_body(&objects, &receiver.source.0, &mut stream, request),
            Err(IntentError::Object(_))
        ));
        objects.inner.bytes.borrow_mut().insert(id, object.clone());
        assert_eq!(
            fixtures
                .sender
                .read_replica_body(&objects, &receiver.source.0, &mut stream, request),
            Ok(ReplicaBodyStep::Skipped)
        );
    }
    let reads = objects.reads.get();
    fixtures
        .sender
        .finish_replica_body(&objects, &receiver.source.0, stream)
        .unwrap();
    assert_eq!(objects.reads.get(), reads);
}
