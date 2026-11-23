use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::FileOperationStage;
use protocol_types::OperationId;
use replica_kernel::objects::MAX_CHUNK_BYTES;
use replica_kernel::retention::RetentionError;

use super::*;

fn prepare_edit(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    actor: &Actor,
) -> (Caller, LocalWorkHandle, FileEditAssembly) {
    let fact = baseline(session, objects, actor, b"abcdef");
    let owner = handle(session, actor);
    preserve(session, objects, &owner, fact.id(), 2..4, b"XY");
    let caller = actor.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
        .unwrap();
    drain(session, objects, &caller, &owner, &assembly);
    (caller, owner, assembly)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn edit_submission_recovers_the_same_operation_and_never_rebases_on_an_ordinary_new_version() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let (caller, owner, assembly) = prepare_edit(&mut session, &mut objects, &alice);
    let status = session.file_edit_status(&owner, IMPORT).unwrap();
    let base = status.origin.base().unwrap().fact_id();
    let source = session
        .kernel()
        .unwrap()
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: base,
                proofs: &[],
            },
        )
        .unwrap();
    let content = session
        .kernel()
        .unwrap()
        .read_file_version(&source)
        .unwrap()
        .content
        .clone();
    let later = retain(&mut session, &alice, vec![base], content);
    let mut service = service();
    let submission = service
        .submit_file_edit(
            &mut session,
            &objects,
            &caller,
            &owner,
            assembly,
            &mut Entropy(0x70),
        )
        .unwrap();
    let operation = OperationId::for_file_edit(IMPORT);
    assert_eq!(submission.operation.id, operation);
    assert_eq!(submission.operation.stage, FileOperationStage::Submitted);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 2);
    session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let owner = handle(&session, &alice);
    assert_eq!(
        session.file_edit_ids(&owner).unwrap().collect::<Vec<_>>(),
        vec![IMPORT]
    );
    assert_eq!(
        service.observe(&session, &caller, operation).unwrap(),
        submission.operation
    );
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
        .unwrap();
    let retried = service
        .submit_file_edit(
            &mut session,
            &objects,
            &caller,
            &owner,
            assembly,
            &mut NoEntropy,
        )
        .unwrap();
    assert_eq!(retried.operation, submission.operation);
    assert_eq!(
        retried.index.expose_secret(),
        submission.index.expose_secret()
    );
    let plan = service
        .prepare(&mut session, &caller, operation, &mut Entropy(0xa0))
        .unwrap();
    assert_eq!(plan.fact().parents.as_slice(), [base]);
    assert_ne!(plan.fact().parents.as_slice(), [later.id()]);
    let ResourceMetadata::File(version) = &plan.fact().metadata else {
        unreachable!()
    };
    assert_eq!(Some(version.content.root_id()), status.root);
    let prepared = service
        .prepare_admission(
            &mut session,
            &caller,
            operation,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            operation,
            prepared,
            &retried.index,
        )
        .unwrap();
    while service
        .advance_file_commit(&session, &objects, &caller, &mut validation)
        .unwrap()
        .is_some()
    {}
    let committed = service
        .commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut Entropy(0xb0),
        )
        .unwrap();
    assert_eq!(committed.stage, FileOperationStage::MetadataCommitted);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 3);
    session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0xc0),
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    assert_eq!(
        service.observe(&session, &caller, operation).unwrap(),
        committed
    );
    let fixed = service.fixed_fact(&session, &caller, operation).unwrap();
    assert_eq!(fixed.parents.as_slice(), [base]);
    let ResourceMetadata::File(version) = fixed.metadata else {
        unreachable!()
    };
    let handle = session
        .kernel()
        .unwrap()
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: committed.metadata.unwrap(),
                proofs: &[],
            },
        )
        .unwrap();
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: handle.version(),
                proofs: &[],
            },
            &retried.index,
            0..version.content.length(),
        )
        .unwrap();
    let mut actual = Vec::new();
    loop {
        match session
            .read_file_range(&objects, &caller, &mut stream)
            .unwrap()
        {
            peer_workflows::FileReadStep::Progress(_) => {}
            peer_workflows::FileReadStep::Fragment(fragment) => {
                actual.extend_from_slice(fragment.as_bytes())
            }
            peer_workflows::FileReadStep::Complete => break,
        }
    }
    session
        .finish_file_range(&objects, &caller, stream)
        .unwrap();
    assert_eq!(actual, b"abXYef");
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn constructing_and_submitting_an_edit_does_not_complete_guarded_commit_with_missing_body() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let key = index();
    let mut entropy = Entropy(0x40);
    let prefix = seal_chunk(
        &key,
        &vec![0; usize::try_from(MAX_CHUNK_BYTES).unwrap()],
        &mut entropy,
    )
    .unwrap();
    let tail = seal_chunk(&key, b"untouched private tail", &mut entropy).unwrap();
    let missing = tail.object.id();
    session
        .cache_object(&mut objects, &prefix.object, &mut entropy)
        .unwrap();
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(vec![prefix.descriptor, tail.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    session
        .cache_object(&mut objects, &root.object, &mut entropy)
        .unwrap();
    let fact = retain(
        &mut session,
        &alice,
        vec![],
        FileContentRef::new(root.descriptor).unwrap(),
    );
    let owner = handle(&session, &alice);
    preserve(&mut session, &mut objects, &owner, fact.id(), 0..2, &[1, 2]);
    let caller = alice.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
        .unwrap();
    drain(&mut session, &mut objects, &caller, &owner, &assembly);
    assert!(!objects.inner.bytes.borrow().contains_key(&missing));
    let mut service = service();
    let submission = service
        .submit_file_edit(
            &mut session,
            &objects,
            &caller,
            &owner,
            assembly,
            &mut Entropy(0x70),
        )
        .unwrap();
    let operation = submission.operation.id;
    service
        .prepare(&mut session, &caller, operation, &mut Entropy(0x80))
        .unwrap();
    let prepared = service
        .prepare_admission(
            &mut session,
            &caller,
            operation,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            operation,
            prepared,
            &submission.index,
        )
        .unwrap();
    loop {
        match service.advance_file_commit(&session, &objects, &caller, &mut validation) {
            Ok(Some(_)) => {}
            Err(IntentError::Retention(RetentionError::MissingObject(id))) => {
                assert_eq!(id, missing);
                break;
            }
            _ => panic!("missing reused body cannot complete validation"),
        }
    }
    assert_eq!(
        service.observe(&session, &caller, operation).unwrap().stage,
        FileOperationStage::Planned
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    session
        .cache_object(&mut objects, &tail.object, &mut Entropy(0x90))
        .unwrap();
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(Some(missing))
    );
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(None)
    );
    let committed = service
        .commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut Entropy(0xa0),
        )
        .unwrap();
    assert_eq!(committed.stage, FileOperationStage::MetadataCommitted);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lost_edit_submission_receipts_retry_one_derived_operation_without_losing_constructed_work() {
    let alice = Actor::new(10);
    for committed in [false, true] {
        let fault = Rc::new(Cell::new(None));
        let (mut session, _) = setup_repository_ready(
            FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let mut objects = CountObjects::default();
        let (caller, owner, assembly) = prepare_edit(&mut session, &mut objects, &alice);
        let original = session.file_edit_status(&owner, IMPORT).unwrap();
        let mut service = service();
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert!(matches!(
            service.submit_file_edit(
                &mut session,
                &objects,
                &caller,
                &owner,
                assembly,
                &mut Entropy(0x70)
            ),
            Err(IntentError::Repository(_))
        ));
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        session = ResourceSession::open(
            session.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let owner = handle(&session, &alice);
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(session.file_edit_status(&owner, IMPORT).unwrap(), original);
        let operation = OperationId::for_file_edit(IMPORT);
        assert_eq!(
            service.observe(&session, &caller, operation).is_ok(),
            committed
        );
        let assembly = session
            .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
            .unwrap();
        let submission = service
            .submit_file_edit(
                &mut session,
                &objects,
                &caller,
                &owner,
                assembly,
                &mut Entropy(0xa0),
            )
            .unwrap();
        assert_eq!(submission.operation.id, operation);
        assert_eq!(submission.operation.stage, FileOperationStage::Submitted);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
        assert_eq!(session.file_edit_status(&owner, IMPORT).unwrap(), original);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn incomplete_or_viewer_owned_construction_never_becomes_shared_editing_qualification() {
    use replica_kernel::authority::Role;
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup_ready(&[&alice, &bob]);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    let mut objects = CountObjects::default();
    let fact = baseline(&mut session, &mut objects, &alice, b"abcdef");
    let owner = handle(&session, &bob);
    preserve(&mut session, &mut objects, &owner, fact.id(), 2..4, b"XY");
    let caller = bob.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
        .unwrap();
    let mut service = service();
    let reads = objects.reads.get();
    assert!(matches!(
        service.submit_file_edit(
            &mut session,
            &objects,
            &caller,
            &owner,
            assembly,
            &mut NoEntropy
        ),
        Err(IntentError::IncompleteFileEdit)
    ));
    assert_eq!(objects.reads.get(), reads);
    let operation = OperationId::for_file_edit(IMPORT);
    assert_eq!(
        service.observe(&session, &caller, operation),
        Err(IntentError::UnknownOperation)
    );
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
        .unwrap();
    drain(&mut session, &mut objects, &caller, &owner, &assembly);
    let submission = service
        .submit_file_edit(
            &mut session,
            &objects,
            &caller,
            &owner,
            assembly,
            &mut Entropy(0x70),
        )
        .unwrap();
    assert_eq!(submission.operation.stage, FileOperationStage::Submitted);
    assert!(matches!(
        service.prepare(&mut session, &caller, operation, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!(
        service.observe(&session, &caller, operation).unwrap().stage,
        FileOperationStage::Submitted
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    support::imports::assert_body(&session, &mut objects, &owner, b"XY");
}
