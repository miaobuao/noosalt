use resource_core::RuleError;
use resource_core::authority::Role;
use resource_core::files::ResourceMetadata;
use resource_service::ResourceSession;
use resource_service::{FileOperationStage, IntentError};
use resource_types::intent::{FileContentRef, FileWriteIntent};
use resource_types::*;

mod support;
use support::*;

const OPERATION: OperationId = OperationId::from_bytes([1; 32]);

fn restore(source: FactId) -> FileWriteIntent {
    FileWriteIntent::Restore {
        target: target(),
        source: FileVersionId::from_fact_id(source),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn duplicate_create_requests_keep_the_original_plan_and_fact_after_admission() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(kernel.kernel().unwrap());
    let mut service = service();
    let mut entropy = Entropy(0x60);
    let intent = FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        content: FileContentRef {
            root: ObjectId::from_bytes([1; 32]),
            length: 0,
        },
    };
    let submitted = service
        .submit(
            &mut kernel,
            &caller,
            OPERATION,
            intent.clone(),
            &mut entropy,
        )
        .unwrap();
    assert_eq!(submitted.stage, FileOperationStage::Submitted);
    assert_eq!(submitted.request, intent.digest());
    let plan = service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let prepared = kernel
        .kernel()
        .unwrap()
        .prepare_file_plan_admission(&caller, plan, &alice.device)
        .unwrap();
    let fact = prepared.fact().clone();
    kernel
        .commit_admission(prepared, &mut Entropy(0x51))
        .unwrap();
    let retried = service
        .submit(&mut kernel, &caller, OPERATION, intent, &mut entropy)
        .unwrap();
    assert_eq!(retried.stage, FileOperationStage::Planned);
    assert_eq!(retried.request, submitted.request);
    let plan = service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    assert_eq!(plan.fact(), &fact.body);
    let prepared = kernel
        .kernel()
        .unwrap()
        .prepare_file_plan_admission(&caller, plan, &alice.device)
        .unwrap();
    assert_eq!(prepared.fact(), &fact);
    assert_eq!(
        kernel.commit_admission(prepared, &mut Entropy(0x51)),
        Ok(fact.id())
    );
    let reader = kernel
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE)
        .unwrap();
    assert_eq!(
        kernel
            .kernel()
            .unwrap()
            .file_history(&reader)
            .unwrap()
            .versions(),
        [fact.id()]
    );
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap(),
        retried
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn restore_retries_never_select_a_new_parent_after_late_metadata_or_admission() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(kernel.kernel().unwrap());
    let first = file(kernel.kernel().unwrap(), &alice, vec![], 1);
    let second = file(kernel.kernel().unwrap(), &alice, vec![first.id()], 2);
    kernel
        .retain_history_candidate(&first, &mut Entropy(0x50))
        .unwrap();
    kernel
        .retain_history_candidate(&second, &mut Entropy(0x50))
        .unwrap();
    let mut service = service();
    let mut entropy = Entropy(0x60);
    let intent = restore(first.id());
    service
        .submit(
            &mut kernel,
            &caller,
            OPERATION,
            intent.clone(),
            &mut entropy,
        )
        .unwrap();
    let fixed = service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap()
        .fact()
        .clone();
    assert_eq!(fixed.parents.as_slice(), [second.id()]);
    let late = file(kernel.kernel().unwrap(), &alice, vec![second.id()], 3);
    kernel
        .retain_history_candidate(&late, &mut Entropy(0x50))
        .unwrap();
    service
        .submit(&mut kernel, &caller, OPERATION, intent, &mut entropy)
        .unwrap();
    let plan = service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    assert_eq!(plan.fact(), &fixed);
    let prepared = kernel
        .kernel()
        .unwrap()
        .prepare_file_plan_admission(&caller, plan, &alice.device)
        .unwrap();
    let restored = prepared.fact().clone();
    kernel
        .commit_admission(prepared, &mut Entropy(0x51))
        .unwrap();
    let retry = service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let prepared = kernel
        .kernel()
        .unwrap()
        .prepare_file_plan_admission(&caller, retry, &alice.device)
        .unwrap();
    assert_eq!(prepared.fact(), &restored);
    kernel
        .commit_admission(prepared, &mut Entropy(0x51))
        .unwrap();
    let reader = kernel
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE)
        .unwrap();
    let history = kernel.kernel().unwrap().file_history(&reader).unwrap();
    assert_eq!(history.versions().len(), 4);
    for version in [first.id(), second.id(), late.id(), restored.id()] {
        assert!(history.versions().contains(&version));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn service_resolves_explicit_save_bases_and_restoration_without_rewriting_history() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(kernel.kernel().unwrap());
    let first = file(kernel.kernel().unwrap(), &alice, vec![], 1);
    let second = file(kernel.kernel().unwrap(), &alice, vec![first.id()], 2);
    kernel
        .retain_history_candidate(&first, &mut Entropy(0x50))
        .unwrap();
    kernel
        .retain_history_candidate(&second, &mut Entropy(0x50))
        .unwrap();
    let mut service = service();
    let mut entropy = Entropy(0x60);
    let save = FileWriteIntent::Save {
        target: target(),
        base: FileVersionId::from_fact_id(first.id()),
        content: FileContentRef {
            root: ObjectId::from_bytes([3; 32]),
            length: 0,
        },
    };
    service
        .submit(&mut kernel, &caller, OPERATION, save, &mut entropy)
        .unwrap();
    let save_plan = service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    assert_eq!(save_plan.fact().parents.as_slice(), [first.id()]);
    assert_eq!(save_plan.fact().profile, PROFILE);
    let ResourceMetadata::File(version) = &save_plan.fact().metadata else {
        panic!("expected a file")
    };
    assert_eq!(version.root, ObjectId::from_bytes([3; 32]));
    assert_eq!(version.length, 0);
    assert_eq!(version.adopted_from, None);

    let restore_id = OperationId::from_bytes([2; 32]);
    service
        .submit(
            &mut kernel,
            &caller,
            restore_id,
            restore(first.id()),
            &mut entropy,
        )
        .unwrap();
    let restore_plan = service
        .prepare(&mut kernel, &caller, restore_id, &mut entropy)
        .unwrap();
    assert_eq!(restore_plan.fact().parents.as_slice(), [second.id()]);
    let ResourceMetadata::File(version) = &restore_plan.fact().metadata else {
        panic!("expected a file")
    };
    assert_eq!(version.root, ObjectId::from_bytes([1; 32]));
    assert_eq!(version.length, u64::MAX);
    assert_eq!(version.adopted_from, Some(first.id()));
    let reader = kernel
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE)
        .unwrap();
    assert_eq!(
        kernel
            .kernel()
            .unwrap()
            .file_history(&reader)
            .unwrap()
            .versions(),
        [first.id(), second.id()]
    );
    let prepared = kernel
        .kernel()
        .unwrap()
        .prepare_file_plan_admission(&caller, restore_plan, &alice.device)
        .unwrap();
    let restored = prepared.fact().id();
    kernel
        .commit_admission(prepared, &mut Entropy(0x51))
        .unwrap();
    assert_eq!(
        kernel
            .kernel()
            .unwrap()
            .file_history(&reader)
            .unwrap()
            .versions(),
        [first.id(), second.id(), restored]
    );

    let wrong_scope = FileWriteIntent::Restore {
        target: ResourceRef {
            domain: DOMAIN,
            resource: ResourceId::from_bytes([9; 32]),
        },
        source: FileVersionId::from_fact_id(first.id()),
    };
    let wrong_id = OperationId::from_bytes([3; 32]);
    service
        .submit(&mut kernel, &caller, wrong_id, wrong_scope, &mut entropy)
        .unwrap();
    assert!(matches!(
        service.prepare(&mut kernel, &caller, wrong_id, &mut entropy),
        Err(IntentError::Rule(RuleError::WrongScope))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn operation_ids_are_subject_scoped_and_every_access_rechecks_authority_and_lock() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    set_member(
        &mut kernel,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let first = file(kernel.kernel().unwrap(), &alice, vec![], 1);
    kernel
        .retain_history_candidate(&first, &mut Entropy(0x50))
        .unwrap();
    let alice_caller = alice.caller(kernel.kernel().unwrap());
    let bob_caller = bob.caller(kernel.kernel().unwrap());
    let mut service = service();
    let mut entropy = Entropy(0x60);
    let intent = restore(first.id());
    service
        .submit(
            &mut kernel,
            &alice_caller,
            OPERATION,
            intent.clone(),
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        service.observe(&kernel, &bob_caller, OPERATION),
        Err(IntentError::UnknownOperation)
    );
    let other_intent = FileWriteIntent::Save {
        target: target(),
        base: FileVersionId::from_fact_id(first.id()),
        content: FileContentRef {
            root: ObjectId::from_bytes([2; 32]),
            length: 0,
        },
    };
    assert_eq!(
        service.submit(
            &mut kernel,
            &alice_caller,
            OPERATION,
            other_intent.clone(),
            &mut entropy
        ),
        Err(IntentError::OperationConflict)
    );
    service
        .submit(
            &mut kernel,
            &bob_caller,
            OPERATION,
            other_intent,
            &mut entropy,
        )
        .unwrap();
    service
        .prepare(&mut kernel, &alice_caller, OPERATION, &mut entropy)
        .unwrap();
    let other = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0xf1),
    )
    .unwrap();
    assert_eq!(
        service.observe(&other, &alice_caller, OPERATION),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    set_member(
        &mut kernel,
        &alice,
        &manager,
        bob.subject.user,
        None,
        vec![first.id()],
        2,
    );
    assert_eq!(
        service.observe(&kernel, &bob_caller, OPERATION),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    assert!(matches!(
        service.prepare(&mut kernel, &bob_caller, OPERATION, &mut entropy),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    service
        .submit(&mut kernel, &alice_caller, OPERATION, intent, &mut entropy)
        .unwrap();
    let stale_plan = service
        .prepare(&mut kernel, &alice_caller, OPERATION, &mut entropy)
        .unwrap();
    assert!(matches!(
        kernel.kernel().unwrap().prepare_file_plan_admission(
            &alice_caller,
            stale_plan,
            &alice.device
        ),
        Err(RuleError::StaleGeneration)
    ));
    kernel.lock().unwrap();
    assert_eq!(
        service.observe(&kernel, &alice_caller, OPERATION),
        Err(IntentError::Rule(RuleError::Locked))
    );
    let fresh = kernel.unlock(alice.subject, &alice.device).unwrap();
    assert_eq!(
        service.observe(&kernel, &alice_caller, OPERATION),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(
        service.observe(&kernel, &fresh, OPERATION).unwrap().stage,
        FileOperationStage::Planned
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_dependencies_preserve_the_request_without_reserving_a_new_plan() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(kernel.kernel().unwrap());
    let first = file(kernel.kernel().unwrap(), &alice, vec![], 1);
    let intent = restore(first.id());
    let mut service = service();
    let mut entropy = Entropy(0x60);
    service
        .submit(&mut kernel, &caller, OPERATION, intent, &mut entropy)
        .unwrap();
    assert!(
        matches!(service.prepare(&mut kernel, &caller, OPERATION, &mut entropy), Err(IntentError::Rule(RuleError::MissingFact(id))) if id == first.id())
    );
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Submitted
    );
    let conflicting = FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        content: FileContentRef {
            root: ObjectId::from_bytes([1; 32]),
            length: u64::MAX,
        },
    };
    assert_eq!(
        service.submit(&mut kernel, &caller, OPERATION, conflicting, &mut entropy),
        Err(IntentError::OperationConflict)
    );
    kernel
        .retain_history_candidate(&first, &mut Entropy(0x50))
        .unwrap();
    assert_eq!(
        service
            .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
            .unwrap()
            .fact()
            .parents
            .as_slice(),
        [first.id()]
    );
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Planned
    );
}
