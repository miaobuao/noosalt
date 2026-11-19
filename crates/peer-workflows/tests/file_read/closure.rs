use super::*;
use protocol_types::LocalStoreId;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_checks_read_actual_complete_closures_with_retry_and_no_persistent_read_state() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let mut parents = Vec::new();
    for parts in [vec![], vec![&b"same"[..], &b"same"[..], &b"\0\xff"[..]]] {
        let body = body(&parts, &mut entropy);
        cache(&mut session, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut session,
            &alice,
            parents,
            body.content.clone(),
            &mut entropy,
        );
        parents = vec![fact.id()];
        let caller = alice.caller(session.kernel().unwrap());
        let records = repository.records.borrow().clone();
        let mut check = session
            .open_file_body_check(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
            )
            .unwrap();
        assert_eq!(check.target(), target());
        assert_eq!(check.version(), fact.id());
        let recoveries = objects.recoveries;
        objects.read_error.set(Some(RepositoryError::Unavailable));
        assert!(matches!(
            session.check_file_body(&objects, &caller, &mut check),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        ));
        let root = objects
            .inner
            .bytes
            .borrow_mut()
            .remove(&body.root.id())
            .unwrap();
        assert!(matches!(
            session.check_file_body(&objects, &caller, &mut check),
            Err(IntentError::MissingFileObject(id)) if id == body.root.id()
        ));
        let mut corrupt = root.clone();
        corrupt.ciphertext[0] ^= 1;
        objects.inner.bytes.borrow_mut().insert(root.id(), corrupt);
        assert!(matches!(
            session.check_file_body(&objects, &caller, &mut check),
            Err(IntentError::Object(_))
        ));
        objects.inner.bytes.borrow_mut().insert(root.id(), root);
        let reads = objects.reads.get();
        let mut visited = Vec::new();
        while let Some(id) = session
            .check_file_body(&objects, &caller, &mut check)
            .unwrap()
        {
            visited.push(id);
        }
        assert_eq!(objects.reads.get() - reads, visited.len() as u64);
        assert_eq!(
            session
                .check_file_body(&objects, &caller, &mut check)
                .unwrap(),
            None
        );
        assert_eq!(objects.reads.get() - reads, visited.len() as u64);
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            0
        );
        let closure = session
            .finish_file_body_check(&objects, &caller, check)
            .unwrap();
        assert_eq!(closure.objects(), &selected(&body));
        assert_eq!(
            closure.body().root().binding(),
            body.content.root().binding()
        );
        assert_eq!(
            closure.body().root().content_length(),
            body.content.length()
        );
        assert_eq!(CanonicalSet::new(visited), selected(&body));
        assert_eq!(objects.recoveries, recoveries);
        assert_eq!(*repository.records.borrow(), records);
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            selected(&body).as_slice().len()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_check_failures_cancellation_and_drop_release_only_their_lease() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for (change, content) in (0..6)
        .map(|change| (change, false))
        .chain([0, 3, 4, 5].map(|change| (change, true)))
    {
        let (mut session, _) = setup_ready(&[&alice, &bob]);
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let body = body(&[], &mut entropy);
        cache(&mut session, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut session,
            &alice,
            vec![],
            body.content.clone(),
            &mut entropy,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let mut check = session
            .open_file_body_check(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
            )
            .unwrap();
        let other = bob.caller(session.kernel().unwrap());
        assert!(matches!(
            session.check_file_body(&objects, &other, &mut check),
            Err(IntentError::Rule(RuleError::WrongSubject))
        ));
        objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
        assert!(matches!(
            session.check_file_body(&objects, &caller, &mut check),
            Err(IntentError::InvalidStore)
        ));
        objects.inner.namespace = None;
        assert_eq!(objects.reads.get(), 0);
        match change {
            0 => {
                let result = if content {
                    session
                        .finish_file_content_check(&objects, &caller, check)
                        .map(drop)
                } else {
                    session
                        .finish_file_body_check(&objects, &caller, check)
                        .map(drop)
                };
                assert!(matches!(
                    result,
                    Err(IntentError::Object(ObjectError::IncompleteValidation))
                ));
            }
            1 => session.cancel_file_body_check(check).unwrap(),
            2 => {
                drop(check);
                // The original lease cleanup runs before collection planning.
                session.plan_collection(&selected(&body)).unwrap();
            }
            _ => {
                // Even a fully traversed empty body must recheck qualification.
                assert_eq!(
                    session
                        .check_file_body(&objects, &caller, &mut check)
                        .unwrap(),
                    Some(body.root.id())
                );
                match change {
                    3 => session.recover(&mut entropy).unwrap(),
                    4 => {
                        let replacement = self::body(&[b"conflicting"], &mut entropy);
                        retain(
                            &mut session,
                            &alice,
                            vec![],
                            replacement.content,
                            &mut entropy,
                        );
                    }
                    _ => {
                        session.lock().unwrap();
                    }
                }
                let reads = objects.reads.get();
                assert!(
                    session
                        .check_file_body(&objects, &caller, &mut check)
                        .is_err()
                );
                let result = if content {
                    session
                        .finish_file_content_check(&objects, &caller, check)
                        .map(drop)
                } else {
                    session
                        .finish_file_body_check(&objects, &caller, check)
                        .map(drop)
                };
                assert!(result.is_err());
                assert_eq!(objects.reads.get(), reads);
                if change == 5 {
                    session.recover(&mut entropy).unwrap();
                }
            }
        }
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            1
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn content_checks_bind_exact_facts_and_body_without_exporting_ungranted_ancestors() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    // Old body bytes are not needed to validate this selected version.
    let old_body = body(&[b"old"], &mut entropy);
    let old = retain(&mut session, &alice, vec![], old_body.content, &mut entropy);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(replica_kernel::authority::Role::Viewer),
        vec![old.id()],
        1,
    );
    let body = body(&[b"selected", b"selected"], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body.content.clone(),
        &mut entropy,
    );
    let successor = retain(
        &mut session,
        &alice,
        vec![fact.id()],
        body.content.clone(),
        &mut entropy,
    );
    for allowed in [false, true] {
        if allowed {
            grant_history(&mut session, &alice, &manager, &bob, old.body().policy);
        }
        let caller = bob.caller(session.kernel().unwrap());
        let records = repository.records.borrow().clone();
        let mut check = session
            .open_file_body_check(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
            )
            .unwrap();
        while session
            .check_file_body(&objects, &caller, &mut check)
            .unwrap()
            .is_some()
        {}
        let reads = objects.reads.get();
        let result = session.finish_file_content_check(&objects, &caller, check);
        if allowed {
            let closure = result.unwrap();
            assert_eq!(closure.target(), target());
            assert_eq!(closure.version(), fact.id());
            let mut expected = vec![old.original().clone(), fact.original().clone()];
            expected.sort_by_key(|original| original.id());
            assert_eq!(closure.facts(), expected);
            assert!(
                closure
                    .facts()
                    .iter()
                    .all(|original| original.id() != successor.id())
            );
            assert_eq!(closure.body().objects(), &selected(&body));
            assert_eq!(
                closure.body().body().root().key().expose_secret(),
                body.content.root().key().expose_secret()
            );
        } else {
            assert!(matches!(
                result,
                Err(IntentError::Rule(RuleError::NotAuthorized))
            ));
        }
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(*repository.records.borrow(), records);
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            selected(&body).as_slice().len()
        );
    }
}
