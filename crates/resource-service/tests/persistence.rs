use std::cell::Cell;
use std::rc::Rc;

use resource_core::RuleError;
use resource_core::authority::Role;
use resource_core::repository::{Repository, RepositoryError, RepositoryTransaction, StoredRecord};
use resource_crypto::{CryptoError, EntropySource, EntropyUnavailable, LocalStoreKey};
use resource_service::{FileIntentService, FileOperationStage, IntentError};
use resource_types::codec::WireValue;
use resource_types::intent::{FileContentRef, FileWriteIntent};
use resource_types::local::RecordRevision;
use resource_types::*;

mod support;
use support::*;

const OPERATION: OperationId = OperationId::from_bytes([0x81; 32]);

fn create() -> FileWriteIntent {
    FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        content: FileContentRef {
            root: ObjectId::from_bytes([0x82; 32]),
            length: u64::MAX,
        },
    }
}

#[derive(Clone, Copy)]
enum Fault {
    BeforeCommit,
    AfterCommit,
    RecoveryBarrier,
}

struct FaultRepository {
    inner: TestRepository,
    fault: Rc<Cell<Option<Fault>>>,
}

impl Repository for FaultRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        if matches!(self.fault.get(), Some(Fault::RecoveryBarrier)) {
            self.fault.take();
            return Err(RepositoryError::Unavailable);
        }
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        match self.fault.take() {
            Some(Fault::BeforeCommit) => Err(RepositoryError::Unavailable),
            Some(Fault::AfterCommit) => {
                self.inner.commit(transaction)?;
                Err(RepositoryError::OutcomeUnknown)
            }
            Some(Fault::RecoveryBarrier) => panic!("expected a recovery barrier, not a commit"),
            None => self.inner.commit(transaction),
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn registration_and_planning_acknowledge_only_committed_state_and_reconcile_lost_acks() {
    let alice = Actor::new(10);
    let (kernel, _) = setup(&[&alice]);
    let caller = alice.caller(&kernel);
    for planning in [false, true] {
        for committed in [false, true] {
            let fault = Rc::new(Cell::new(None));
            let repository = FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            };
            let mut entropy = Entropy(0x60);
            let mut service =
                FileIntentService::create(repository, STORE, store_key(), &mut entropy).unwrap();
            if planning {
                service
                    .submit(&kernel, &caller, OPERATION, create(), &mut entropy)
                    .unwrap();
            }
            fault.set(Some(if committed {
                Fault::AfterCommit
            } else {
                Fault::BeforeCommit
            }));
            let error = if planning {
                service
                    .prepare(&kernel, &caller, OPERATION, &mut entropy)
                    .err()
                    .unwrap()
            } else {
                service
                    .submit(&kernel, &caller, OPERATION, create(), &mut entropy)
                    .unwrap_err()
            };
            assert_eq!(
                error,
                IntentError::Repository(if committed {
                    RepositoryError::OutcomeUnknown
                } else {
                    RepositoryError::Unavailable
                })
            );
            assert_eq!(
                service.observe(&kernel, &caller, OPERATION),
                Err(IntentError::RecoveryRequired)
            );
            fault.set(Some(Fault::RecoveryBarrier));
            assert_eq!(
                service.recover(),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            );
            assert_eq!(
                service.observe(&kernel, &caller, OPERATION),
                Err(IntentError::RecoveryRequired)
            );
            service.recover().unwrap();
            if !planning && !committed {
                assert_eq!(
                    service.observe(&kernel, &caller, OPERATION),
                    Err(IntentError::UnknownOperation)
                );
                service
                    .submit(&kernel, &caller, OPERATION, create(), &mut entropy)
                    .unwrap();
            }
            let status = service.observe(&kernel, &caller, OPERATION).unwrap();
            let planned = planning && committed;
            assert_eq!(
                status.stage,
                if planned {
                    FileOperationStage::Planned
                } else {
                    FileOperationStage::Submitted
                }
            );
            assert_eq!(status.revision.get(), if planned { 2 } else { 1 });
            let mut changed = create();
            if let FileWriteIntent::Create { content, .. } = &mut changed {
                content.length = 0;
            }
            assert_eq!(
                service.submit(&kernel, &caller, OPERATION, changed, &mut entropy),
                Err(IntentError::OperationConflict)
            );
            let reader = kernel.open_read(&caller, DOMAIN, RESOURCE).unwrap();
            assert!(kernel.file_history(&reader).unwrap().versions().is_empty());
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn restored_fixed_proposals_never_rebase_and_reauthorization_is_exact_and_generation_bound() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(&kernel);
    let first = file(&kernel, &alice, vec![], 1);
    let second = file(&kernel, &alice, vec![first.id()], 2);
    kernel.retain_history_candidate(&first).unwrap();
    kernel.retain_history_candidate(&second).unwrap();
    let mut service = service();
    let mut entropy = Entropy(0x60);
    service
        .submit(
            &kernel,
            &caller,
            OPERATION,
            FileWriteIntent::Restore {
                target: target(),
                source: FileVersionId::from_fact_id(first.id()),
            },
            &mut entropy,
        )
        .unwrap();
    let plan = service
        .prepare(&kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let old_admission = kernel
        .prepare_file_plan_admission(&caller, plan, &alice.device)
        .unwrap();
    let fixed = plan.fact().to_canonical_bytes();
    let repository = service.into_repository();
    let (mut fresh_kernel, _) = setup_with_entropy(&[&alice], 0xf1);
    fresh_kernel.retain_history_candidate(&first).unwrap();
    fresh_kernel.retain_history_candidate(&second).unwrap();
    let late = file(&fresh_kernel, &alice, vec![second.id()], 3);
    fresh_kernel.retain_history_candidate(&late).unwrap();
    let caller = alice.caller(&fresh_kernel);
    assert_eq!(
        fresh_kernel.commit_admission(old_admission),
        Err(RuleError::StaleGeneration)
    );
    let mut recovered = FileIntentService::open(repository, STORE, store_key()).unwrap();
    assert!(matches!(
        recovered.prepare(&fresh_kernel, &caller, OPERATION, &mut entropy),
        Err(IntentError::NeedsReauthorization)
    ));
    assert_eq!(
        recovered
            .fixed_fact(&fresh_kernel, &caller, OPERATION)
            .unwrap()
            .to_canonical_bytes(),
        fixed
    );
    let admission = recovered
        .reauthorize(&fresh_kernel, &caller, OPERATION, &alice.device)
        .unwrap();
    assert_eq!(admission.fact().body.parents.as_slice(), [second.id()]);
    assert_eq!(admission.fact().body.to_canonical_bytes(), fixed);
    let result = admission.fact().clone();
    fresh_kernel.commit_admission(admission).unwrap();
    let retry = recovered
        .reauthorize(&fresh_kernel, &caller, OPERATION, &alice.device)
        .unwrap();
    assert_eq!(retry.fact(), &result);
    fresh_kernel.commit_admission(retry).unwrap();
    let reader = fresh_kernel.open_read(&caller, DOMAIN, RESOURCE).unwrap();
    assert_eq!(
        fresh_kernel.file_history(&reader).unwrap().versions().len(),
        4
    );
    let prepared = recovered
        .reauthorize(&fresh_kernel, &caller, OPERATION, &alice.device)
        .unwrap();
    fresh_kernel.lock().unwrap();
    assert!(matches!(
        recovered.reauthorize(&fresh_kernel, &caller, OPERATION, &alice.device),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    fresh_kernel.unlock(alice.subject, &alice.device).unwrap();
    assert_eq!(
        fresh_kernel.commit_admission(prepared),
        Err(RuleError::StaleGeneration)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovered_requests_keep_subject_isolation_and_never_reauthorize_a_closed_phase() {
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
    let alice_caller = alice.caller(&kernel);
    let bob_caller = bob.caller(&kernel);
    let mut service = service();
    let mut entropy = Entropy(0x60);
    service
        .submit(&kernel, &alice_caller, OPERATION, create(), &mut entropy)
        .unwrap();
    service
        .prepare(&kernel, &alice_caller, OPERATION, &mut entropy)
        .unwrap();
    let fixed = service
        .fixed_fact(&kernel, &alice_caller, OPERATION)
        .unwrap();
    let service = FileIntentService::open(service.into_repository(), STORE, store_key()).unwrap();
    assert_eq!(
        service.observe(&kernel, &bob_caller, OPERATION),
        Err(IntentError::UnknownOperation)
    );
    set_member(
        &mut kernel,
        &alice,
        &manager,
        bob.subject.user,
        None,
        vec![],
        2,
    );
    assert!(matches!(
        service.reauthorize(&kernel, &alice_caller, OPERATION, &alice.device),
        Err(IntentError::Rule(RuleError::ClosedPhase))
    ));
    assert_eq!(
        service
            .fixed_fact(&kernel, &alice_caller, OPERATION)
            .unwrap(),
        fixed
    );
    assert!(matches!(
        kernel.prepare_fixed_file_admission(&bob_caller, &fixed, &bob.device),
        Err(RuleError::WrongSubject)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_store_identity_key_record_context_and_entropy_fail_closed() {
    let alice = Actor::new(10);
    let (kernel, _) = setup(&[&alice]);
    let caller = alice.caller(&kernel);
    let repository = TestRepository::default();
    let mut service =
        FileIntentService::create(repository.clone(), STORE, store_key(), &mut Entropy(0x50))
            .unwrap();
    assert!(matches!(
        FileIntentService::open(
            repository.clone(),
            STORE,
            LocalStoreKey::from_bytes([0x43; 32])
        ),
        Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert!(matches!(
        FileIntentService::open(
            repository.clone(),
            LocalStoreId::from_bytes([0x40; 32]),
            store_key()
        ),
        Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert!(matches!(
        FileIntentService::open(TestRepository::default(), STORE, store_key()),
        Err(IntentError::InvalidStore)
    ));
    assert!(matches!(
        FileIntentService::create(repository.clone(), STORE, store_key(), &mut Entropy(0x60)),
        Err(IntentError::Repository(RepositoryError::Conflict))
    ));
    struct NoEntropy;
    impl EntropySource for NoEntropy {
        fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            Err(EntropyUnavailable)
        }
    }
    assert_eq!(
        service.submit(&kernel, &caller, OPERATION, create(), &mut NoEntropy),
        Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
    );
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION),
        Err(IntentError::UnknownOperation)
    );
    let mut entropy = Entropy(0x61);
    service
        .submit(&kernel, &caller, OPERATION, create(), &mut entropy)
        .unwrap();
    let key = *repository
        .records
        .borrow()
        .keys()
        .find(|key| **key != LocalRecordId::from_bytes([0; 32]))
        .unwrap();
    let original = repository.records.borrow()[&key].clone();
    for change in 0..2 {
        let mut tampered = original.clone();
        if change == 0 {
            tampered.value.ciphertext[0] ^= 1;
        } else {
            tampered.revision = RecordRevision::from_u64(2).unwrap();
        }
        repository.records.borrow_mut().insert(key, tampered);
        assert_eq!(
            service.observe(&kernel, &caller, OPERATION),
            Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
        );
    }
    repository
        .records
        .borrow_mut()
        .insert(key, original.clone());
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Submitted
    );
    service
        .prepare(&kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let planned = repository.records.borrow()[&key].clone();
    repository.records.borrow_mut().insert(key, original);
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    );
    service.recover().unwrap();
    assert!(matches!(
        service.prepare(&kernel, &caller, OPERATION, &mut entropy),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    ));
    repository.records.borrow_mut().remove(&key);
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    );
    repository.records.borrow_mut().insert(key, planned);
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Planned
    );
}

#[cfg(unix)]
#[test]
fn sqlite_roundtrip_keeps_workflow_private_and_does_not_restore_old_capabilities() {
    use resource_repository::SqliteRepository;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let directory = loop {
        let path = std::env::temp_dir().join(format!(
            "noosalt-workflow-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => break path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("{error}"),
        }
    };
    let path = directory.join("repository.sqlite");
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(&kernel);
    let mut entropy = Entropy(0x60);
    let mut service = FileIntentService::create(
        SqliteRepository::create(&path).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let intent = create();
    service
        .submit(&kernel, &caller, OPERATION, intent.clone(), &mut entropy)
        .unwrap();
    let plan = service
        .prepare(&kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let fact = plan.fact().clone();
    let admitted = kernel
        .prepare_file_plan_admission(&caller, plan, &alice.device)
        .unwrap();
    let result = admitted.fact().clone();
    kernel.commit_admission(admitted).unwrap();
    for entry in std::fs::read_dir(&directory).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        for private in [
            intent.to_canonical_bytes(),
            fact.to_canonical_bytes(),
            alice.subject.to_canonical_bytes(),
            OPERATION.as_bytes().to_vec(),
            store_key().expose_secret().to_vec(),
        ] {
            assert!(!bytes.windows(private.len()).any(|window| window == private));
        }
    }
    drop(service.into_repository());
    let service =
        FileIntentService::open(SqliteRepository::open(&path).unwrap(), STORE, store_key())
            .unwrap();
    assert_eq!(
        service.fixed_fact(&kernel, &caller, OPERATION).unwrap(),
        fact
    );
    let prepared = service
        .reauthorize(&kernel, &caller, OPERATION, &alice.device)
        .unwrap();
    assert_eq!(prepared.fact(), &result);
    assert_eq!(kernel.commit_admission(prepared), Ok(result.id()));
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Planned
    );
    drop(service.into_repository());
    std::fs::remove_dir_all(directory).unwrap();
}
