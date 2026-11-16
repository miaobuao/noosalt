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
        assert_eq!(reads.get(), 3);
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
