use super::*;

fn head(session: &ResourceSession<impl Repository>) -> DomainControlId {
    session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn seal_output_requires_each_exact_sources_disclosure_without_full_inventory_access() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let repository = TestRepository::default();
    let (mut sender, manager) = setup_repository_ready(
        AuditedRepository {
            inner: repository.clone(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let private = file(sender.kernel().unwrap(), &alice, vec![], 1);
    sender
        .retain_history_candidate(private.original(), &mut Entropy(0x70))
        .unwrap();
    set_member(
        &mut sender,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![private.id()],
        0x60,
    );
    let private_boundary = head(&sender);
    make_ready(&mut sender, &alice, &manager, vec![]);
    let empty_boundary = head(&sender);
    let shared = file(sender.kernel().unwrap(), &alice, vec![private.id()], 2);
    sender
        .retain_history_candidate(shared.original(), &mut Entropy(0x71))
        .unwrap();
    set_member(
        &mut sender,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![shared.id()],
        0x61,
    );
    let shared_boundary = head(&sender);
    make_ready(&mut sender, &alice, &manager, vec![]);
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        sender.kernel().unwrap(),
        &bob,
    );
    let before = repository.records.borrow().clone();
    audit.reads.set(0);
    assert!(matches!(
        sender.open_replica_resource_seal_source(
            source::view(&sender, &out, target()),
            &out.0,
            private_boundary,
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!(audit.reads.get(), 1);
    for (boundary, ids) in [
        (empty_boundary, vec![]),
        (shared_boundary, vec![shared.id()]),
    ] {
        let source = sender
            .open_replica_resource_seal_source(
                source::view(&sender, &out, target()),
                &out.0,
                boundary,
            )
            .unwrap();
        assert_eq!(source.target(), target());
        assert_eq!(source.control(), boundary);
        assert_eq!(source.proof().facts, CanonicalSet::new(ids));
        let index = sender
            .local_history_seal_index(DOMAIN, boundary)
            .unwrap()
            .unwrap();
        source.proof().verify(DOMAIN, index.commitment()).unwrap();
        let reads = audit.reads.get();
        sender
            .check_replica_resource_seal_source(&source, &out.0)
            .unwrap();
        let mut wait = sender
            .replica_resource_seal_source_invalidated(&source, &out.0)
            .unwrap();
        assert!(!source::invalidated(&mut wait));
        assert_eq!(audit.reads.get(), reads);
    }
    let reads = audit.reads.get();
    let unknown_target = ResourceRef {
        domain: DOMAIN,
        resource: ResourceId::from_bytes([0xfe; 32]),
    };
    let absence = sender
        .open_replica_resource_seal_source(
            source::view(&sender, &out, unknown_target),
            &out.0,
            shared_boundary,
        )
        .unwrap();
    assert!(absence.proof().facts.as_slice().is_empty());
    assert!(!source::invalidated(
        &mut sender
            .replica_resource_seal_source_invalidated(&absence, &out.0)
            .unwrap()
    ));
    let reads = reads + 1;
    let unknown = DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    assert!(matches!(
        sender.open_replica_resource_seal_source(
            source::view(&sender, &out, target()),
            &out.0,
            unknown,
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    let (other, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        sender.kernel().unwrap(),
        &bob,
    );
    assert!(
        sender
            .open_replica_resource_seal_source(
                source::view(&sender, &out, target()),
                &other.0,
                shared_boundary,
            )
            .is_err()
    );
    assert_eq!(audit.reads.get(), reads);
    let (to_original_reader, _) = connect(
        sender.kernel().unwrap(),
        &bob,
        sender.kernel().unwrap(),
        &alice,
    );
    let original_reader_source = sender
        .open_replica_resource_seal_source(
            source::view(&sender, &to_original_reader, target()),
            &to_original_reader.0,
            private_boundary,
        )
        .unwrap();
    assert_eq!(
        original_reader_source.proof().facts,
        CanonicalSet::new(vec![private.id()])
    );
    assert_eq!(*repository.records.borrow(), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn seal_output_rechecks_after_journal_reads_and_never_revives_after_lock_recovery() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (_, mut sender, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let fact = file(sender.kernel().unwrap(), &alice, vec![], 1);
    sender
        .retain_history_candidate(fact.original(), &mut Entropy(0x70))
        .unwrap();
    let boundary = head(&sender);
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        sender.kernel().unwrap(),
        &bob,
    );
    let guard = out.0.close_on_drop();
    *audit.on_read.borrow_mut() = Some(Box::new(move || drop(guard)));
    let reads = audit.reads.get();
    assert!(matches!(
        sender.open_replica_resource_seal_source(
            source::view(&sender, &out, target()),
            &out.0,
            boundary,
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(audit.reads.get(), reads + 1);
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        sender.kernel().unwrap(),
        &bob,
    );
    let source = sender
        .open_replica_resource_seal_source(source::view(&sender, &out, target()), &out.0, boundary)
        .unwrap();
    let mut wait = sender
        .replica_resource_seal_source_invalidated(&source, &out.0)
        .unwrap();
    sender.lock().unwrap();
    assert!(source::invalidated(&mut wait));
    let reads = audit.reads.get();
    assert!(
        sender
            .check_replica_resource_seal_source(&source, &out.0)
            .is_err()
    );
    assert_eq!(audit.reads.get(), reads);
    sender.recover(&mut Entropy(0x80)).unwrap();
    assert!(
        sender
            .check_replica_resource_seal_source(&source, &out.0)
            .is_err()
    );
}
