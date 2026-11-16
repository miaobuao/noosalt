use std::cell::Cell;
use std::rc::Rc;

use resource_core::authority::{DomainChange, Role};
use resource_core::repository::{Repository, RepositoryError, RepositoryTransaction, StoredRecord};
use resource_core::{ControlTransition, RuleError};
use resource_service::{ControlEvidence, ControlEvidenceKey, IntentError, ResourceSession};
use resource_types::local::LocalRecordPurpose;
use resource_types::{AccessDomainId, DomainControlId, LocalRecordId, ObjectId, UserId};

mod support;
use support::*;

struct CountedRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
}

impl Repository for CountedRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn indexed_originals_survive_completion_and_replay_without_scans_or_new_records() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let reads = Rc::new(Cell::new(0));
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository(
        CountedRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let user = ControlEvidenceKey::User(alice.subject.user, alice.genesis.id());
    let genesis = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let domain = ControlEvidenceKey::Domain(DOMAIN, genesis);
    let expected_domain = session.local_control_evidence(domain).unwrap().unwrap();
    assert!(
        matches!(&expected_domain, ControlEvidence::DomainGenesis(value) if value.id() == genesis)
    );
    let record = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    let id = DomainControlId::from_object_id(record.object_id());
    let control = ControlEvidenceKey::Domain(DOMAIN, id);
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record.clone())),
            &mut Entropy(0x60),
        )
        .unwrap();
    assert_eq!(
        session.local_control_evidence(control).unwrap(),
        Some(ControlEvidence::DomainControl(Box::new(record.clone())))
    );
    // Local completion must not replace the signed record at the same ID.
    session
        .finish_domain(
            DOMAIN,
            id,
            &seal_index(session.kernel().unwrap(), vec![]),
            &mut Entropy(0x61),
        )
        .unwrap();
    for replay in [false, true] {
        if replay {
            session = ResourceSession::open(
                session.into_repository(),
                STORE,
                store_key(),
                &mut Entropy(0x70),
            )
            .unwrap();
        }
        let before = repository.records.borrow().clone();
        reads.set(0);
        assert_eq!(
            session.local_control_evidence(user).unwrap(),
            Some(ControlEvidence::UserGenesis(Box::new(
                alice.genesis.clone()
            )))
        );
        assert_eq!(
            session.local_control_evidence(domain).unwrap(),
            Some(expected_domain.clone())
        );
        assert_eq!(
            session.local_control_evidence(control).unwrap(),
            Some(ControlEvidence::DomainControl(Box::new(record.clone())))
        );
        assert_eq!(reads.get(), 3);
        assert_eq!(
            session.local_history_seal_index(DOMAIN, id),
            Ok(Some(resource_types::seal::HistorySealIndex::empty(DOMAIN)))
        );
        assert_eq!(reads.get(), 4);
        for absent in [
            ControlEvidenceKey::User(UserId::from_bytes([0xff; 32]), alice.genesis.id()),
            ControlEvidenceKey::Domain(AccessDomainId::from_bytes([0xff; 32]), id),
            ControlEvidenceKey::Domain(
                DOMAIN,
                DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
            ),
        ] {
            assert_eq!(session.local_control_evidence(absent), Ok(None));
        }
        assert_eq!(reads.get(), 4);
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record.clone())),
                &mut Entropy(0x75),
            )
            .unwrap();
        assert_eq!(*repository.records.borrow(), before);
    }
    reads.set(0);
    session.lock().unwrap();
    assert_eq!(
        session.local_control_evidence(user),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(reads.get(), 0);
    session.recover(&mut Entropy(0x80)).unwrap();
    reads.set(0);
    assert_eq!(
        session.local_control_evidence(user),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(reads.get(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn indexed_original_reads_authenticate_the_journal_and_close_the_store_on_corruption() {
    let alice = Actor::new(10);
    for missing in [false, true] {
        let repository = TestRepository::default();
        let (mut session, _) = setup_repository(repository.clone(), &[&alice], 0xf0);
        let key = ControlEvidenceKey::User(alice.subject.user, alice.genesis.id());
        let location = store_key().record_id(
            STORE,
            LocalRecordPurpose::SessionEntry,
            &1_u64.to_be_bytes(),
        );
        if missing {
            repository.records.borrow_mut().remove(&location);
        } else {
            repository
                .records
                .borrow_mut()
                .get_mut(&location)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        }
        assert!(session.local_control_evidence(key).is_err());
        assert_eq!(
            session.local_control_evidence(key),
            Err(IntentError::RecoveryRequired)
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        assert!(session.recover(&mut Entropy(0x80)).is_err());
        assert_eq!(
            session.local_control_evidence(key),
            Err(IntentError::RecoveryRequired)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_seals_preserve_exact_incremental_partitions_through_retries_and_replay() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let reads = Rc::new(Cell::new(0));
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository(
        CountedRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let genesis = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    reads.set(0);
    assert_eq!(session.local_history_seal_index(DOMAIN, genesis), Ok(None));
    assert_eq!(reads.get(), 0);

    make_ready(&mut session, &alice, &manager, vec![]);
    let first = file(session.kernel().unwrap(), &alice, vec![], 1);
    let other_resource = resource_types::ResourceId::from_bytes([0x92; 32]);
    let mut body = first.body().clone();
    body.resource = other_resource;
    let other = seal_fact(session.kernel().unwrap(), &alice, body);
    for fact in [&first, &other] {
        session
            .retain_history_candidate(fact.original(), &mut Entropy(0x50))
            .unwrap();
    }
    let mut expected = Vec::new();
    for (nonce, ids) in [(1, vec![first.id(), other.id()]), (2, vec![first.id()])] {
        let index = seal_index(session.kernel().unwrap(), ids.clone());
        let record = domain_record(
            session.kernel().unwrap(),
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(if nonce == 1 {
                    Role::Editor
                } else {
                    Role::Viewer
                }),
            },
            ids,
            nonce,
        );
        let id = DomainControlId::from_object_id(record.object_id());
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record)),
                &mut Entropy(0x60),
            )
            .unwrap();
        reads.set(0);
        assert_eq!(session.local_history_seal_index(DOMAIN, id), Ok(None));
        assert_eq!(reads.get(), 0);
        session
            .finish_domain(DOMAIN, id, &index, &mut Entropy(0x61))
            .unwrap();
        expected.push((id, index));
    }
    for replay in [false, true] {
        if replay {
            session = ResourceSession::open(
                session.into_repository(),
                STORE,
                store_key(),
                &mut Entropy(0x70),
            )
            .unwrap();
        }
        let before = repository.records.borrow().clone();
        reads.set(0);
        for (id, index) in &expected {
            let actual = session
                .local_history_seal_index(DOMAIN, *id)
                .unwrap()
                .unwrap();
            assert_eq!(&actual, index);
            for resource in [support::RESOURCE, other_resource] {
                assert!(
                    actual
                        .prove(resource)
                        .verify(DOMAIN, index.commitment())
                        .is_ok()
                );
            }
        }
        assert_eq!(reads.get(), expected.len());
        let wrong_domain = AccessDomainId::from_bytes([0xff; 32]);
        assert_eq!(
            session.local_history_seal_index(wrong_domain, expected[0].0),
            Ok(None)
        );
        assert_eq!(reads.get(), expected.len());
        // Ready retries have no additions and must never replace the first
        // completion, even when its facts overlap an earlier confirmed basis.
        for (id, _) in &expected {
            session
                .finish_domain(
                    DOMAIN,
                    *id,
                    &resource_types::seal::HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x75),
                )
                .unwrap();
        }
        assert_eq!(*repository.records.borrow(), before);
    }
    session.lock().unwrap();
    reads.set(0);
    assert_eq!(
        session.local_history_seal_index(DOMAIN, expected[0].0),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(reads.get(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_seals_require_completion_durability_and_authenticate_the_original_entry() {
    use resource_core::repository::RepositoryError;

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for committed in [false, true] {
        let repository = TestRepository::default();
        let fault = Rc::new(Cell::new(None));
        let (mut session, manager) = setup_repository(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        make_ready(&mut session, &alice, &manager, vec![]);
        let first = file(session.kernel().unwrap(), &alice, vec![], 1);
        session
            .retain_history_candidate(first.original(), &mut Entropy(0x50))
            .unwrap();
        let expected = seal_index(session.kernel().unwrap(), vec![first.id()]);
        let record = domain_record(
            session.kernel().unwrap(),
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Editor),
            },
            vec![first.id()],
            1,
        );
        let id = DomainControlId::from_object_id(record.object_id());
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record)),
                &mut Entropy(0x60),
            )
            .unwrap();
        let before = repository.records.borrow().clone();
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert_eq!(
            session.finish_domain(DOMAIN, id, &expected, &mut Entropy(0x61)),
            Err(IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            }))
        );
        assert_eq!(
            session.local_history_seal_index(DOMAIN, id),
            Err(IntentError::RecoveryRequired)
        );
        // A separate cold open sees only durable entries, while in-process
        // recovery subsequently persists the original prepared completion.
        let cold =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x70))
                .unwrap();
        assert_eq!(
            cold.local_history_seal_index(DOMAIN, id),
            Ok(committed.then(|| expected.clone()))
        );
        session.recover(&mut Entropy(0x80)).unwrap();
        assert_eq!(
            session.local_history_seal_index(DOMAIN, id),
            Ok(Some(expected))
        );
        let location = *repository
            .records
            .borrow()
            .keys()
            .find(|key| !before.contains_key(key))
            .unwrap();
        // Corrupt or remove exactly the completion, after its locator is live.
        if committed {
            repository
                .records
                .borrow_mut()
                .get_mut(&location)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        } else {
            repository.records.borrow_mut().remove(&location);
        }
        assert!(session.local_history_seal_index(DOMAIN, id).is_err());
        assert_eq!(
            session.local_history_seal_index(DOMAIN, id),
            Err(IntentError::RecoveryRequired)
        );
        assert!(session.recover(&mut Entropy(0x90)).is_err());
    }
}
