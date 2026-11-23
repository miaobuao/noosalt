use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::FileWriteIntent;
use peer_workflows::{FileOperationStage, IntentError, ResourceSession};
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::files::{DirectoryChange, ResourceMetadata};
use replica_kernel::repository::RepositoryError;
use replica_kernel::{ControlTransition, RuleError};

use crate::support;
use support::*;

const OPERATION: OperationId = OperationId::from_bytes([0x81; 32]);
const DIRECTORY: ResourceId = ResourceId::from_bytes([0xb2; 32]);

fn create() -> FileWriteIntent {
    FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        write_policy: ResourceWritePolicy::DomainEditors,
        content: content(ObjectId::from_bytes([0x82; 32]), u64::MAX),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn admission_and_operation_result_are_atomic_across_lost_acks_and_process_recovery() {
    let alice = Actor::new(10);
    for committed in [false, true] {
        let repository = TestRepository::default();
        let fault = Rc::new(Cell::new(None));
        let (mut session, _) = setup_repository_ready(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let mut service = service();
        let mut entropy = Entropy(0x60);
        service
            .submit(&mut session, &caller, OPERATION, create(), &mut entropy)
            .unwrap();
        service
            .prepare(&mut session, &caller, OPERATION, &mut entropy)
            .unwrap();
        let prepared = service
            .prepare_admission(
                &mut session,
                &caller,
                OPERATION,
                &alice.device,
                &mut Entropy(0x91),
            )
            .unwrap();
        let fact = prepared.fact().clone();
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert_eq!(
            service.commit(&mut session, &caller, OPERATION, prepared, &mut entropy),
            Err(IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            }))
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));

        // A new process has no in-memory pending transaction. It sees both
        // metadata and result, or neither; it never infers a commit from intent.
        let recovered =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90))
                .unwrap();
        let fresh = alice.caller(recovered.kernel().unwrap());
        let status = service.observe(&recovered, &fresh, OPERATION).unwrap();
        assert_eq!(
            status.stage,
            if committed {
                FileOperationStage::MetadataCommitted
            } else {
                FileOperationStage::Planned
            }
        );
        assert_eq!(status.metadata, committed.then_some(fact.id()));
        assert_eq!(
            recovered.kernel().unwrap().retained_fact_count(),
            u64::from(committed)
        );
        assert_eq!(
            recovered
                .retention()
                .unwrap()
                .is_protected(ObjectId::from_bytes([0x82; 32])),
            committed
        );
        drop(recovered);

        fault.set(Some(Fault::RecoveryBarrier));
        assert_eq!(
            session.recover(&mut entropy),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        session.recover(&mut entropy).unwrap();
        assert_eq!(
            service.observe(&session, &caller, OPERATION),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        let caller = alice.caller(session.kernel().unwrap());
        let status = service.observe(&session, &caller, OPERATION).unwrap();
        assert_eq!(status.stage, FileOperationStage::MetadataCommitted);
        assert_eq!(status.revision.get(), 4);
        assert_eq!(status.metadata, Some(fact.id()));
        let before = repository.records.borrow().clone();
        let retry = service.reauthorize(&session, &caller, OPERATION).unwrap();
        assert_eq!(
            service.commit(&mut session, &caller, OPERATION, retry, &mut entropy),
            Ok(status)
        );
        assert_eq!(*repository.records.borrow(), before);
        assert_eq!(
            service.submit(&mut session, &caller, OPERATION, create(), &mut entropy),
            Ok(status)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unsealed_versions_and_directory_conflicts_survive_without_reopening_closed_work() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup_ready(&[&alice, &bob]);
    let mut entropy = Entropy(0x60);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let first = file(session.kernel().unwrap(), &alice, vec![], 1);
    let offline = file(session.kernel().unwrap(), &bob, vec![first.id()], 2);
    for fact in [&first, &offline] {
        session
            .retain_history_candidate(fact.original(), &mut entropy)
            .unwrap();
    }
    let directory = |session: &ResourceSession<_>, parents: Vec<FactId>, change| {
        let mut body = file(session.kernel().unwrap(), &alice, parents, 0)
            .body()
            .clone();
        body.resource = DIRECTORY;
        body.metadata = ResourceMetadata::Directory(change);
        seal_fact(session.kernel().unwrap(), &alice, body)
    };
    let init = directory(
        &session,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let create = directory(
        &session,
        vec![init.id()],
        DirectoryChange::Create {
            entry: EntryId::from_bytes([1; 32]),
            name: EntryName::new("private-name").unwrap(),
            target: target(),
        },
    );
    for fact in [&init, &create] {
        let prepared = session
            .kernel()
            .unwrap()
            .prepare_admission(&caller, fact)
            .unwrap();
        session.commit_admission(prepared, &mut entropy).unwrap();
    }
    let rename = directory(
        &session,
        vec![create.id()],
        DirectoryChange::Rename {
            entry: EntryId::from_bytes([1; 32]),
            observed: CanonicalSet::new(vec![create.id()]),
            name: EntryName::new("renamed").unwrap(),
        },
    );
    let remove = directory(
        &session,
        vec![create.id()],
        DirectoryChange::Remove {
            entry: EntryId::from_bytes([1; 32]),
            observed: CanonicalSet::new(vec![create.id()]),
        },
    );
    for fact in [&rename, &remove] {
        session
            .retain_history_candidate(fact.original(), &mut entropy)
            .unwrap();
    }
    let handle = session
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, DIRECTORY, &[])
        .unwrap();
    let view = session.kernel().unwrap().directory_view(&handle).unwrap();
    assert_eq!(view.entries()[0].versions().len(), 1);
    let mut session =
        ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let handle = session
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, DIRECTORY, &[])
        .unwrap();
    assert_eq!(
        session.kernel().unwrap().directory_view(&handle).unwrap(),
        view
    );
    let handle = session
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .file_history(&handle)
            .unwrap()
            .versions(),
        [first.id(), offline.id()]
    );
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        None,
        vec![first.id(), init.id(), create.id(), rename.id(), remove.id()],
        2,
    );
    let session =
        ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let handle = session
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .file_history(&handle)
            .unwrap()
            .versions(),
        [first.id()]
    );
    assert_eq!(
        session.kernel().unwrap().read_fact(&handle, offline.id()),
        Err(RuleError::ClosedPhase)
    );
    assert!(
        session
            .kernel()
            .unwrap()
            .history_seal_index(DOMAIN, &CanonicalSet::new(vec![offline.id()]))
            .is_ok()
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 6);
    assert!(matches!(
        session.kernel().unwrap().open_read(
            &bob.caller(session.kernel().unwrap()),
            DOMAIN,
            RESOURCE,
            &[]
        ),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_checks_the_exact_committed_operation_effect_not_just_the_metadata_frontier() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let caller = alice.caller(session.kernel().unwrap());
    let mut service = service();
    let mut entropy = Entropy(0x60);
    service
        .submit(&mut session, &caller, OPERATION, create(), &mut entropy)
        .unwrap();
    service
        .prepare(&mut session, &caller, OPERATION, &mut entropy)
        .unwrap();
    let key = operation_key(alice.subject, OPERATION);
    let planned = repository.records.borrow()[&key].clone();
    let prepared = service
        .prepare_admission(
            &mut session,
            &caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    service
        .commit(&mut session, &caller, OPERATION, prepared, &mut entropy)
        .unwrap();
    drop(session);
    let committed = repository.records.borrow()[&key].clone();
    for change in 0..3 {
        match change {
            0 => {
                repository.records.borrow_mut().remove(&key);
            }
            1 => {
                repository.records.borrow_mut().insert(key, planned.clone());
            }
            _ => {
                let mut corrupt = committed.clone();
                corrupt.value.ciphertext[0] ^= 1;
                repository.records.borrow_mut().insert(key, corrupt);
            }
        }
        assert!(matches!(
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut entropy),
            Err(IntentError::InvalidSessionState)
        ));
    }
    repository.records.borrow_mut().insert(key, committed);
    assert!(ResourceSession::open(repository, STORE, store_key(), &mut entropy).is_ok());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn operation_commit_rejects_substitution_and_stale_generations_without_recording_a_result() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let caller = alice.caller(session.kernel().unwrap());
    let mut service = service();
    let mut entropy = Entropy(0x60);
    let mut other = file(session.kernel().unwrap(), &alice, vec![], 0x84)
        .body()
        .clone();
    other.resource = DIRECTORY;
    let other = seal_fact(session.kernel().unwrap(), &alice, other);
    session
        .retain_history_candidate(other.original(), &mut entropy)
        .unwrap();
    service
        .submit(&mut session, &caller, OPERATION, create(), &mut entropy)
        .unwrap();
    service
        .prepare(&mut session, &caller, OPERATION, &mut entropy)
        .unwrap();
    let wrong = file(session.kernel().unwrap(), &alice, vec![], 0x83);
    let wrong = session
        .kernel()
        .unwrap()
        .prepare_admission(&caller, &wrong)
        .unwrap();
    let before = repository.records.borrow().clone();
    assert_eq!(
        service.commit(&mut session, &caller, OPERATION, wrong, &mut entropy),
        Err(IntentError::InvalidOperation)
    );
    assert_eq!(*repository.records.borrow(), before);

    let prepared = service
        .prepare_admission(
            &mut session,
            &caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    let seal = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Seal,
        vec![other.id()],
        1,
    );
    let control = DomainControlId::from_object_id(seal.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(seal)),
            &mut entropy,
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            control,
            &seal_index(session.kernel().unwrap(), vec![other.id()]),
            &mut entropy,
        )
        .unwrap();
    let before = repository.records.borrow().clone();
    assert_eq!(
        service.commit(&mut session, &caller, OPERATION, prepared, &mut entropy),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(*repository.records.borrow(), before);
    assert_eq!(
        service.observe(&session, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Planned
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    let prepared = service
        .prepare_admission(
            &mut session,
            &caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    session.lock().unwrap();
    assert_eq!(
        service.commit(&mut session, &caller, OPERATION, prepared, &mut entropy),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(*repository.records.borrow(), before);
}
