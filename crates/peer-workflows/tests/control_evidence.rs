use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{ControlEvidence, ControlEvidenceKey, IntentError, ResourceSession};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{AccessDomainId, DomainControlId, LocalRecordId, ObjectId, UserId};
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{ControlTransition, RuleError};

use crate::support;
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
            Ok(Some(protocol_types::seal::HistorySealIndex::empty(DOMAIN)))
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
    let other_resource = protocol_types::ResourceId::from_bytes([0x92; 32]);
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
                    &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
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
    use replica_kernel::repository::RepositoryError;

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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn control_evidence_closure_deduplicates_diamonds_and_preserves_observation_order() {
    use protocol_crypto::{DeviceSigner, DeviceSigningKey, HpkeReceivingKey, ManagementSigningKey};
    use protocol_types::control::ControlScope;
    use protocol_types::{CanonicalSet, EndpointId, IntentNonce, UserControlId};
    use replica_kernel::authority::{DomainGenesis, DomainProposal, DomainRecovery};
    use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
    use replica_kernel::{
        Appointment, ControlRecord, DeviceRef, Kernel, Request, SignedRequest, Subject,
    };

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let unrelated = Actor::new(70);
    let reads = Rc::new(Cell::new(0));
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository(
        CountedRepository {
            inner: repository,
            reads: reads.clone(),
        },
        &[&alice, &bob, &carol, &unrelated],
        0xf0,
    );

    let enroll_device = |user: UserId, seed: u8| {
        let mut entropy = Entropy(seed);
        let sign = DeviceSigningKey::generate(&mut entropy).unwrap();
        let recv = HpkeReceivingKey::generate(&mut entropy).unwrap();
        DeviceRegistration::sign(
            user,
            EndpointId::from_bytes([seed; 32]),
            recv.public_key(),
            &sign,
        )
        .unwrap()
    };

    // Unrelated user and domain activity must never enter DOMAIN's closure.
    let unrelated_u1 = user_record(
        &unrelated,
        unrelated.genesis.id(),
        DeviceChanges {
            enroll: vec![enroll_device(unrelated.subject.user, 0x10)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(unrelated_u1)),
            &mut Entropy(0x11),
        )
        .unwrap();
    let other_domain = AccessDomainId::from_bytes([0xa9; 32]);
    let other_manager =
        ManagementSigningKey::generate(ControlScope::Domain(other_domain), &mut Entropy(0x12))
            .unwrap();
    let other_genesis = DomainGenesis::sign(
        other_domain,
        unrelated.reference(session.kernel().unwrap()),
        Appointment::new(0, unrelated.subject, &other_manager).unwrap(),
        unrelated.reference(session.kernel().unwrap()),
        protocol_crypto::DomainIndexKey::from_bytes(other_domain, [0x39; 32]).commitment(),
        IntentNonce::from_bytes([0x13; 32]),
        &unrelated.device,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::CreateDomain(Box::new(other_genesis)),
            &mut Entropy(0x14),
        )
        .unwrap();

    // Phase 1 secret (Alice only), then admit Bob (Manager) and rotate.
    make_ready(&mut session, &alice, &manager, vec![]);
    let phase1_policy = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Manager {
            editors: true,
            viewers: true,
        }),
        vec![],
        2,
    );
    make_ready(&mut session, &alice, &manager, vec![]);

    // Bob forks his user control chain, then recovers via UserRecovery, enrolling bob_d2
    // and retiring his original device *after* RotateSecret already bound bob.genesis.
    let bob_fork_a = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![enroll_device(bob.subject.user, 0x18)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        3,
    );
    let bob_fork_b = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![enroll_device(bob.subject.user, 0x1c)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        4,
    );
    let bob_fork_a_id = UserControlId::from_object_id(bob_fork_a.object_id());
    let bob_fork_b_id = UserControlId::from_object_id(bob_fork_b.object_id());
    for fork in [bob_fork_a, bob_fork_b] {
        session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(fork)),
                &mut Entropy(0x20),
            )
            .unwrap();
    }
    let mut bob_entropy = Entropy(0x22);
    let bob_d2_sign = DeviceSigningKey::generate(&mut bob_entropy).unwrap();
    let bob_d2_recv = HpkeReceivingKey::generate(&mut bob_entropy).unwrap();
    let bob_d2_mgr =
        ManagementSigningKey::generate(ControlScope::User(bob.subject.user), &mut bob_entropy)
            .unwrap();
    let bob_d2_subject = Subject {
        user: bob.subject.user,
        device: bob_d2_sign.device_id(),
    };
    let bob_d2_reg = DeviceRegistration::sign(
        bob.subject.user,
        EndpointId::from_bytes([0x32; 32]),
        bob_d2_recv.public_key(),
        &bob_d2_sign,
    )
    .unwrap();
    let bob_recovery = UserRecovery::sign(
        CanonicalSet::new(vec![bob_fork_a_id, bob_fork_b_id]),
        bob_fork_a_id,
        DeviceChanges {
            enroll: vec![bob_d2_reg],
            retire: CanonicalSet::new(vec![bob.subject.device]),
            next_manager: Some(Appointment::new(1, bob_d2_subject, &bob_d2_mgr).unwrap()),
        },
        IntentNonce::from_bytes([0x25; 32]),
        &bob.root,
    )
    .unwrap();
    let bob_recovery_id = bob_recovery.id();
    session
        .apply_control(
            ControlTransition::RecoverUser(Box::new(bob_recovery)),
            &mut Entropy(0x26),
        )
        .unwrap();

    // Admit Carol, advance Carol's user frontier, rotate to bob_d2 + Alice + Carol,
    // grant phase1 history to Carol, then hand off domain management to bob_d2.
    set_member(
        &mut session,
        &alice,
        &manager,
        carol.subject.user,
        Some(Role::Viewer),
        vec![],
        5,
    );
    make_ready(&mut session, &alice, &manager, vec![]);
    let carol_u1 = user_record(
        &carol,
        carol.genesis.id(),
        DeviceChanges {
            enroll: vec![enroll_device(carol.subject.user, 0x27)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        7,
    );
    let carol_u1_id = UserControlId::from_object_id(carol_u1.object_id());
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(carol_u1)),
            &mut Entropy(0x2b),
        )
        .unwrap();

    let alice_caller = alice.caller(session.kernel().unwrap());
    let grant_plan = session
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &alice_caller,
            DOMAIN,
            phase1_policy,
            &CanonicalSet::new(vec![carol.subject.user]),
            IntentNonce::from_bytes([0x2c; 32]),
        )
        .unwrap();
    let grant = session
        .prepare_history_key_grant_with_stored_secret(
            &alice_caller,
            &grant_plan,
            &mut Entropy(0x2d),
        )
        .unwrap();
    let grant_record = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        vec![],
        6,
    );
    let grant_id = DomainControlId::from_object_id(grant_record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(grant_record)),
            &mut Entropy(0x2f),
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            grant_id,
            &seal_index(session.kernel().unwrap(), vec![]),
            &mut Entropy(0x30),
        )
        .unwrap();

    let bob_domain_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x28)).unwrap();
    let handoff = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Handoff {
            manager: Appointment::new(1, bob_d2_subject, &bob_domain_mgr).unwrap(),
            host: DeviceRef {
                subject: bob_d2_subject,
                control: bob_recovery_id,
            },
        },
        vec![],
        8,
    );
    let handoff_id = DomainControlId::from_object_id(handoff.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(handoff)),
            &mut Entropy(0x29),
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            handoff_id,
            &seal_index(session.kernel().unwrap(), vec![]),
            &mut Entropy(0x2a),
        )
        .unwrap();

    // Alice enrolls alice_d2 and retires her original device *after* signing DomainGenesis, GrantHistory, and Handoff.
    let mut alice_entropy = Entropy(0x31);
    let alice_d2_sign = DeviceSigningKey::generate(&mut alice_entropy).unwrap();
    let alice_d2_recv = HpkeReceivingKey::generate(&mut alice_entropy).unwrap();
    let alice_d2_mgr =
        ManagementSigningKey::generate(ControlScope::User(alice.subject.user), &mut alice_entropy)
            .unwrap();
    let alice_d2_subject = Subject {
        user: alice.subject.user,
        device: alice_d2_sign.device_id(),
    };
    let alice_d2_reg = DeviceRegistration::sign(
        alice.subject.user,
        EndpointId::from_bytes([0x33; 32]),
        alice_d2_recv.public_key(),
        &alice_d2_sign,
    )
    .unwrap();
    let alice_u1 = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![alice_d2_reg],
            retire: CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(Appointment::new(1, alice_d2_subject, &alice_d2_mgr).unwrap()),
        },
        9,
    );
    let alice_u1_id = UserControlId::from_object_id(alice_u1.object_id());
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(alice_u1)),
            &mut Entropy(0x34),
        )
        .unwrap();

    // Leave an uncompleted domain control on top of handoff_id, then recover Domain via alice.root -> alice_d2.
    let pending_req = Request {
        scope: ControlScope::Domain(DOMAIN),
        predecessor: handoff_id,
        term: 1,
        requester: DeviceRef {
            subject: alice_d2_subject,
            control: alice_u1_id,
        },
        nonce: IntentNonce::from_bytes([0x35; 32]),
        action: DomainProposal {
            change: DomainChange::SetMember {
                user: carol.subject.user,
                role: Some(Role::Editor),
            },
            seal: seal_index(session.kernel().unwrap(), vec![]).commitment(),
        },
    };
    let pending_record = ControlRecord::sign(
        SignedRequest::sign(pending_req, &alice_d2_sign).unwrap(),
        DeviceRef {
            subject: bob_d2_subject,
            control: bob_recovery_id,
        },
        &bob_domain_mgr,
    )
    .unwrap();
    let pending_id = DomainControlId::from_object_id(pending_record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(pending_record)),
            &mut Entropy(0x36),
        )
        .unwrap();

    let recovery_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x37)).unwrap();
    let domain_recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.subject.user,
            parents: CanonicalSet::new(vec![pending_id]),
            selected: handoff_id,
            manager: Appointment::new(2, alice_d2_subject, &recovery_mgr).unwrap(),
            host: DeviceRef {
                subject: alice_d2_subject,
                control: alice_u1_id,
            },
            nonce: IntentNonce::from_bytes([0x38; 32]),
            signature: protocol_types::Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    let domain_recovery_id = domain_recovery.id();
    session
        .apply_control(
            ControlTransition::RecoverDomain(Box::new(domain_recovery)),
            &mut Entropy(0x39),
        )
        .unwrap();

    // Append a later successor not referenced by domain_recovery_id; it must stay excluded.
    let later_req = Request {
        scope: ControlScope::Domain(DOMAIN),
        predecessor: domain_recovery_id,
        term: 2,
        requester: DeviceRef {
            subject: alice_d2_subject,
            control: alice_u1_id,
        },
        nonce: IntentNonce::from_bytes([0x3a; 32]),
        action: DomainProposal {
            change: DomainChange::SetMember {
                user: carol.subject.user,
                role: None,
            },
            seal: seal_index(session.kernel().unwrap(), vec![]).commitment(),
        },
    };
    let later_record = ControlRecord::sign(
        SignedRequest::sign(later_req, &alice_d2_sign).unwrap(),
        DeviceRef {
            subject: alice_d2_subject,
            control: alice_u1_id,
        },
        &recovery_mgr,
    )
    .unwrap();
    let later_id = DomainControlId::from_object_id(later_record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(later_record)),
            &mut Entropy(0x3b),
        )
        .unwrap();

    let target_seed = ControlEvidenceKey::Domain(DOMAIN, domain_recovery_id);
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
        reads.set(0);
        assert_eq!(
            session.local_control_evidence_closure([]),
            Ok(Some(Vec::new()))
        );
        assert_eq!(reads.get(), 0);

        let missing = ControlEvidenceKey::Domain(
            DOMAIN,
            DomainControlId::from_object_id(ObjectId::from_bytes([0xfe; 32])),
        );
        assert_eq!(
            session.local_control_evidence_closure([target_seed, missing]),
            Ok(None)
        );
        assert_eq!(reads.get(), 0);

        let closure = session
            .local_control_evidence_closure([
                target_seed,
                target_seed,
                ControlEvidenceKey::User(bob.subject.user, bob.genesis.id()),
                ControlEvidenceKey::User(carol.subject.user, carol_u1_id),
            ])
            .unwrap()
            .unwrap();
        // Every unique journal entry in the closure is read at most once.
        assert_eq!(reads.get(), closure.len());
        let keys: Vec<_> = closure.iter().map(|item| item.key().unwrap()).collect();
        assert!(keys.contains(&ControlEvidenceKey::User(bob.subject.user, bob_fork_a_id)));
        assert!(keys.contains(&ControlEvidenceKey::User(bob.subject.user, bob_fork_b_id)));
        assert!(keys.contains(&ControlEvidenceKey::User(bob.subject.user, bob_recovery_id)));
        assert!(keys.contains(&ControlEvidenceKey::User(carol.subject.user, carol_u1_id)));
        assert!(keys.contains(&ControlEvidenceKey::User(alice.subject.user, alice_u1_id)));
        assert!(keys.contains(&ControlEvidenceKey::Domain(DOMAIN, grant_id)));
        assert!(keys.contains(&ControlEvidenceKey::Domain(DOMAIN, pending_id)));
        assert!(keys.contains(&target_seed));
        assert!(!keys.iter().any(|key| matches!(
            key,
            ControlEvidenceKey::User(user, _) if *user == unrelated.subject.user
        )));
        assert!(!keys.iter().any(|key| matches!(
            key,
            ControlEvidenceKey::Domain(domain, _) if *domain == other_domain
        )));
        assert!(!keys.contains(&ControlEvidenceKey::Domain(DOMAIN, later_id)));

        // Replaying the returned sequence into a fresh Kernel succeeds even though
        // both Alice's and Bob's original devices were later retired in the same closure.
        let mut fresh = Kernel::new(&mut Entropy(0x88)).unwrap();
        for item in &closure {
            match item {
                ControlEvidence::UserGenesis(genesis) => {
                    fresh
                        .apply_control(&ControlTransition::InitializeUser {
                            genesis: genesis.clone(),
                            expected_user: genesis.user,
                            expected_profile: IDENTITY_PROFILE,
                        })
                        .unwrap();
                }
                ControlEvidence::UserControl(record) => {
                    fresh
                        .apply_control(&ControlTransition::ObserveUser(record.clone()))
                        .unwrap();
                }
                ControlEvidence::UserRecovery(recovery) => {
                    fresh
                        .apply_control(&ControlTransition::RecoverUser(recovery.clone()))
                        .unwrap();
                }
                ControlEvidence::DomainGenesis(genesis) => {
                    fresh
                        .apply_control(&ControlTransition::CreateDomain(genesis.clone()))
                        .unwrap();
                }
                ControlEvidence::DomainControl(record) => {
                    let id = DomainControlId::from_object_id(record.object_id());
                    fresh
                        .apply_control(&ControlTransition::ObserveDomain(record.clone()))
                        .unwrap();
                    if id != pending_id {
                        fresh
                            .apply_control(&ControlTransition::FinishDomain {
                                domain: DOMAIN,
                                control: id,
                                facts: vec![],
                            })
                            .unwrap();
                    }
                }
                ControlEvidence::DomainRecovery(recovery) => {
                    fresh
                        .apply_control(&ControlTransition::RecoverDomain(recovery.clone()))
                        .unwrap();
                }
            }
        }
        assert_eq!(
            fresh.authority(DOMAIN).unwrap().current_control().unwrap(),
            domain_recovery_id
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn control_evidence_closure_blocks_when_locked_and_closes_store_on_corrupt_ancestor() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for missing in [false, true] {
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
        let child =
            ControlEvidenceKey::Domain(DOMAIN, DomainControlId::from_object_id(record.object_id()));
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record)),
                &mut Entropy(0x40),
            )
            .unwrap();

        session.lock().unwrap();
        reads.set(0);
        assert_eq!(
            session.local_control_evidence_closure([]),
            Err(IntentError::Rule(RuleError::Locked))
        );
        assert_eq!(
            session.local_control_evidence_closure([child]),
            Err(IntentError::Rule(RuleError::Locked))
        );
        assert_eq!(reads.get(), 0);
        session.unlock(alice.subject, &alice.device).unwrap();

        // Entry 1 is alice.genesis, a transitive dependency of `child`.
        let ancestor_location = store_key().record_id(
            STORE,
            LocalRecordPurpose::SessionEntry,
            &1_u64.to_be_bytes(),
        );
        if missing {
            repository.records.borrow_mut().remove(&ancestor_location);
        } else {
            repository
                .records
                .borrow_mut()
                .get_mut(&ancestor_location)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        }
        assert!(session.local_control_evidence_closure([child]).is_err());
        assert_eq!(
            session.local_control_evidence_closure([child]),
            Err(IntentError::RecoveryRequired)
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        assert!(session.recover(&mut Entropy(0x80)).is_err());
    }
}
