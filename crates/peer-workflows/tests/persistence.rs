use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::FileWriteIntent;
use peer_workflows::{FileIntentService, FileOperationStage, IntentError, ResourceSession};
use protocol_crypto::{CryptoError, EntropySource, EntropyUnavailable, LocalStoreKey};
use protocol_types::codec::WireValue;
use protocol_types::local::RecordRevision;
use protocol_types::*;
use replica_kernel::RuleError;
use replica_kernel::authority::Role;
use replica_kernel::repository::RepositoryError;

use crate::support;
use support::*;

#[path = "persistence/candidates.rs"]
mod candidates;

const OPERATION: OperationId = OperationId::from_bytes([0x81; 32]);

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
fn registration_and_planning_acknowledge_only_committed_state_and_reconcile_lost_acks() {
    let alice = Actor::new(10);
    for planning in [false, true] {
        for committed in [false, true] {
            let fault = Rc::new(Cell::new(None));
            let repository = FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            };
            let mut entropy = Entropy(0x60);
            let (mut kernel, _) = setup_repository_ready(repository, &[&alice], 0xf0);
            let mut service = service();
            let caller = alice.caller(kernel.kernel().unwrap());
            if planning {
                service
                    .submit(&mut kernel, &caller, OPERATION, create(), &mut entropy)
                    .unwrap();
            }
            fault.set(Some(if committed {
                Fault::AfterCommit
            } else {
                Fault::BeforeCommit
            }));
            let error = if planning {
                service
                    .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
                    .err()
                    .unwrap()
            } else {
                service
                    .submit(&mut kernel, &caller, OPERATION, create(), &mut entropy)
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
                kernel.recover(&mut entropy),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            );
            assert_eq!(
                service.observe(&kernel, &caller, OPERATION),
                Err(IntentError::RecoveryRequired)
            );
            kernel.recover(&mut entropy).unwrap();
            let caller = alice.caller(kernel.kernel().unwrap());
            if !planning && !committed {
                assert_eq!(
                    service.observe(&kernel, &caller, OPERATION),
                    Err(IntentError::UnknownOperation)
                );
                service
                    .submit(&mut kernel, &caller, OPERATION, create(), &mut entropy)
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
                *content = support::content(content.root_id(), 0);
            }
            assert_eq!(
                service.submit(&mut kernel, &caller, OPERATION, changed, &mut entropy),
                Err(IntentError::OperationConflict)
            );
            let reader = kernel
                .kernel()
                .unwrap()
                .open_read(&caller, DOMAIN, RESOURCE, &[])
                .unwrap();
            assert!(
                kernel
                    .kernel()
                    .unwrap()
                    .file_history(&reader)
                    .unwrap()
                    .versions()
                    .is_empty()
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn restored_fixed_proposals_never_rebase_and_reauthorization_is_exact_and_generation_bound() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup_ready(&[&alice]);
    let caller = alice.caller(kernel.kernel().unwrap());
    let first = file(kernel.kernel().unwrap(), &alice, vec![], 1);
    let second = file(kernel.kernel().unwrap(), &alice, vec![first.id()], 2);
    kernel
        .retain_history_candidate(first.original(), &mut Entropy(0x50))
        .unwrap();
    kernel
        .retain_history_candidate(second.original(), &mut Entropy(0x50))
        .unwrap();
    let mut service = service();
    let mut entropy = Entropy(0x60);
    service
        .submit(
            &mut kernel,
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
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let fixed = plan.fact().to_canonical_bytes();
    let old_admission = service
        .prepare_admission(&mut kernel, &caller, OPERATION, &alice.device, &mut entropy)
        .unwrap();
    let repository = kernel.into_repository();
    let mut fresh_kernel =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xf1)).unwrap();
    fresh_kernel
        .retain_history_candidate(first.original(), &mut Entropy(0x50))
        .unwrap();
    fresh_kernel
        .retain_history_candidate(second.original(), &mut Entropy(0x50))
        .unwrap();
    let late = file(fresh_kernel.kernel().unwrap(), &alice, vec![second.id()], 3);
    fresh_kernel
        .retain_history_candidate(late.original(), &mut Entropy(0x50))
        .unwrap();
    let caller = alice.caller(fresh_kernel.kernel().unwrap());
    assert_eq!(
        fresh_kernel.commit_admission(old_admission, &mut Entropy(0x51)),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    let mut recovered = FileIntentService::new();
    assert!(matches!(
        recovered.prepare(&mut fresh_kernel, &caller, OPERATION, &mut entropy),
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
        .prepare_admission(
            &mut fresh_kernel,
            &caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    assert_eq!(admission.fact().body().parents.as_slice(), [second.id()]);
    assert_eq!(admission.fact().body().to_canonical_bytes(), fixed);
    let result = admission.fact().clone();
    fresh_kernel
        .commit_admission(admission, &mut Entropy(0x51))
        .unwrap();
    let retry = recovered
        .reauthorize(&fresh_kernel, &caller, OPERATION)
        .unwrap();
    assert_eq!(retry.fact(), &result);
    fresh_kernel
        .commit_admission(retry, &mut Entropy(0x51))
        .unwrap();
    let reader = fresh_kernel
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        fresh_kernel
            .kernel()
            .unwrap()
            .file_history(&reader)
            .unwrap()
            .versions()
            .len(),
        4
    );
    let prepared = recovered
        .reauthorize(&fresh_kernel, &caller, OPERATION)
        .unwrap();
    fresh_kernel.lock().unwrap();
    fresh_kernel.recover(&mut entropy).unwrap();
    assert!(matches!(
        recovered.reauthorize(&fresh_kernel, &caller, OPERATION),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    fresh_kernel.unlock(alice.subject, &alice.device).unwrap();
    assert_eq!(
        fresh_kernel.commit_admission(prepared, &mut Entropy(0x51)),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovered_requests_keep_subject_isolation_and_never_reauthorize_a_closed_phase() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup_ready(&[&alice, &bob]);
    set_member_ready(
        &mut kernel,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let alice_caller = alice.caller(kernel.kernel().unwrap());
    let mut service = service();
    let mut entropy = Entropy(0x60);
    service
        .submit(
            &mut kernel,
            &alice_caller,
            OPERATION,
            create(),
            &mut entropy,
        )
        .unwrap();
    service
        .prepare(&mut kernel, &alice_caller, OPERATION, &mut entropy)
        .unwrap();
    let fixed = service
        .fixed_fact(&kernel, &alice_caller, OPERATION)
        .unwrap();
    let mut kernel =
        ResourceSession::open(kernel.into_repository(), STORE, store_key(), &mut entropy).unwrap();
    let service = FileIntentService::new();
    let alice_caller = alice.caller(kernel.kernel().unwrap());
    let bob_caller = bob.caller(kernel.kernel().unwrap());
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
        service.prepare_admission(
            &mut kernel,
            &alice_caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x91)
        ),
        Err(IntentError::Rule(RuleError::ClosedPhase))
    ));
    assert_eq!(
        service
            .fixed_fact(&kernel, &alice_caller, OPERATION)
            .unwrap(),
        fixed
    );
    assert!(matches!(
        kernel.kernel().unwrap().prepare_fixed_file_admission(
            &bob_caller,
            &fixed,
            &protocol_crypto::PhaseSecret::from_bytes([0; 32]),
            &bob.device,
            &mut Entropy(0x93)
        ),
        Err(RuleError::WrongSubject)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_store_identity_key_record_context_and_entropy_fail_closed() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut kernel, _) = setup_repository_ready(repository.clone(), &[&alice], 0x50);
    let mut caller = alice.caller(kernel.kernel().unwrap());
    let mut service = service();
    assert!(matches!(
        ResourceSession::open(
            repository.clone(),
            STORE,
            LocalStoreKey::from_bytes([0x43; 32]),
            &mut Entropy(0xf1)
        ),
        Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert!(matches!(
        ResourceSession::open(
            repository.clone(),
            LocalStoreId::from_bytes([0x40; 32]),
            store_key(),
            &mut Entropy(0xf1)
        ),
        Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert!(matches!(
        ResourceSession::open(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xf1)
        ),
        Err(IntentError::InvalidStore)
    ));
    assert!(matches!(
        ResourceSession::create(repository.clone(), STORE, store_key(), &mut Entropy(0x60)),
        Err(IntentError::Repository(RepositoryError::Conflict))
    ));
    struct NoEntropy;
    impl EntropySource for NoEntropy {
        fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            Err(EntropyUnavailable)
        }
    }
    assert_eq!(
        service.submit(&mut kernel, &caller, OPERATION, create(), &mut NoEntropy),
        Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
    );
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION),
        Err(IntentError::UnknownOperation)
    );
    let mut entropy = Entropy(0x61);
    service
        .submit(&mut kernel, &caller, OPERATION, create(), &mut entropy)
        .unwrap();
    let key = operation_key(alice.subject, OPERATION);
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
        repository
            .records
            .borrow_mut()
            .insert(key, original.clone());
        assert_eq!(
            service.observe(&kernel, &caller, OPERATION),
            Err(IntentError::RecoveryRequired)
        );
        kernel.recover(&mut entropy).unwrap();
        caller = alice.caller(kernel.kernel().unwrap());
    }
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Submitted
    );
    service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let planned = repository.records.borrow()[&key].clone();
    repository.records.borrow_mut().insert(key, original);
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    );
    kernel.recover(&mut entropy).unwrap();
    let caller = alice.caller(kernel.kernel().unwrap());
    assert!(matches!(
        service.prepare(&mut kernel, &caller, OPERATION, &mut entropy),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    ));
    kernel.recover(&mut entropy).unwrap();
    let caller = alice.caller(kernel.kernel().unwrap());
    repository.records.borrow_mut().remove(&key);
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    );
    repository.records.borrow_mut().insert(key, planned);
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION),
        Err(IntentError::RecoveryRequired)
    );
    kernel.recover(&mut entropy).unwrap();
    let caller = alice.caller(kernel.kernel().unwrap());
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Planned
    );
}

#[cfg(unix)]
#[test]
fn sqlite_roundtrip_keeps_workflow_private_and_does_not_restore_old_capabilities() {
    use local_repository::SqliteRepository;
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
    let mut entropy = Entropy(0x60);
    let mut kernel = ResourceSession::create(
        SqliteRepository::create(&path).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    bootstrap_ready(&mut kernel, &[&alice], &mut entropy);
    let caller = alice.caller(kernel.kernel().unwrap());
    let mut service = service();
    let intent = create();
    service
        .submit(
            &mut kernel,
            &caller,
            OPERATION,
            intent.clone(),
            &mut entropy,
        )
        .unwrap();
    let plan = service
        .prepare(&mut kernel, &caller, OPERATION, &mut entropy)
        .unwrap();
    let fact = plan.fact().clone();
    let admitted = service
        .prepare_admission(&mut kernel, &caller, OPERATION, &alice.device, &mut entropy)
        .unwrap();
    let result = admitted.fact().clone();
    let committed = service
        .commit(&mut kernel, &caller, OPERATION, admitted, &mut entropy)
        .unwrap();
    assert_eq!(committed.stage, FileOperationStage::MetadataCommitted);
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
    drop(kernel.into_repository());
    let mut kernel = ResourceSession::open(
        SqliteRepository::open(&path).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let service = FileIntentService::new();
    let caller = alice.caller(kernel.kernel().unwrap());
    assert_eq!(service.observe(&kernel, &caller, OPERATION), Ok(committed));
    assert_eq!(
        service.fixed_fact(&kernel, &caller, OPERATION).unwrap(),
        fact
    );
    let prepared = service.reauthorize(&kernel, &caller, OPERATION).unwrap();
    assert_eq!(prepared.fact(), &result);
    assert_eq!(
        kernel.commit_admission(prepared, &mut Entropy(0x51)),
        Ok(result.id())
    );
    assert_eq!(
        service.observe(&kernel, &caller, OPERATION).unwrap().stage,
        FileOperationStage::MetadataCommitted
    );
    drop(kernel.into_repository());
    std::fs::remove_dir_all(directory).unwrap();
}
