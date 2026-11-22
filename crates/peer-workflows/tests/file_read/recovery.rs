use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::FileBodyCheck;
use protocol_types::LocalRecordId;
use replica_kernel::files::OpenedResourceFact;
use replica_kernel::repository::{RepositoryTransaction, StoredRecord};

use super::*;

#[derive(Clone, Default)]
struct MaterialRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
    fail: Rc<Cell<Option<usize>>>,
}

impl Repository for MaterialRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        let read = self.reads.get() + 1;
        self.reads.set(read);
        if self.fail.get() == Some(read) {
            self.fail.set(None);
            return Err(RepositoryError::Unavailable);
        }
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

fn check<'a>(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut CountObjects,
    caller: &Caller,
    version: protocol_types::FactId,
    key: &'a DomainIndexKey,
) -> FileBodyCheck<'a> {
    let mut check = session
        .open_file_body_check(
            objects,
            caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version,
                proofs: &[],
            },
            key,
        )
        .unwrap();
    while session
        .check_file_body(objects, caller, &mut check)
        .unwrap()
        .is_some()
    {}
    check
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_material_opens_exact_ancestry_across_rotations_and_deduplicates_sources() {
    let alice = Actor::new(10);
    let repository = MaterialRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x60);
    let mut objects = CountObjects::default();
    let old_body = body(&[b"unavailable old body"], &mut entropy);
    let old = retain(&mut session, &alice, vec![], old_body.content, &mut entropy);
    make_ready(&mut session, &alice, &manager, vec![old.id()]);
    let body = body(&[b"selected", b"selected"], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let current = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body.content.clone(),
        &mut entropy,
    );
    let selected = retain(
        &mut session,
        &alice,
        vec![current.id()],
        body.content.clone(),
        &mut entropy,
    );
    // A later source is deliberately cached; this closure must exclude it.
    make_ready(
        &mut session,
        &alice,
        &manager,
        vec![current.id(), selected.id()],
    );
    let caller = alice.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut entropy)
        .unwrap();
    let records = repository.inner.records.borrow().clone();
    let checked = check(&mut session, &mut objects, &caller, selected.id(), &key);
    let object_reads = objects.reads.get();
    repository.reads.set(0);
    let material = session
        .finish_file_recovery_material_check(&objects, &caller, checked)
        .unwrap();
    assert_eq!(repository.reads.get(), 3); // Stable index plus two exact sources.
    assert_eq!(objects.reads.get(), object_reads);
    assert_eq!(*repository.inner.records.borrow(), records);
    assert_eq!(material.content().version(), selected.id());
    assert_eq!(material.phases().len(), 2);
    assert!(
        material
            .phases()
            .windows(2)
            .all(|pair| pair[0].binding().distribution < pair[1].binding().distribution)
    );
    assert_eq!(material.index().expose_secret(), key.expose_secret());
    assert!(
        material
            .index()
            .verify_commitment(material.index_binding().commitment)
    );
    let mut expected = vec![old, current, selected];
    expected.sort_by_key(OpenedResourceFact::id);
    let mut recovered_content = None;
    for (original, expected) in material.content().facts().iter().zip(&expected) {
        let source = session
            .kernel()
            .unwrap()
            .historical_phase_secret_source(DOMAIN, original.encrypted.header.context.policy)
            .unwrap();
        let phase = material
            .phases()
            .iter()
            .find(|phase| phase.binding() == source)
            .unwrap();
        let opened =
            OpenedResourceFact::open(original.clone(), phase.binding(), phase.secret()).unwrap();
        assert_eq!(opened, *expected);
        if opened.id() == material.content().version() {
            let replica_kernel::files::ResourceMetadata::File(version) = &opened.body().metadata
            else {
                panic!("selected version changed resource kind");
            };
            recovered_content = Some(version.content.clone());
        }
    }
    assert_eq!(material.content().facts().len(), expected.len());
    let mut validation = replica_kernel::objects::FileBodyClosureValidation::new(
        recovered_content.unwrap().into_root(),
        material.index(),
    )
    .unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&objects.inner.bytes.borrow()[&binding.object_id])
            .unwrap();
    }
    assert_eq!(
        validation.finish().unwrap().objects(),
        material.content().body().objects()
    );
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&file_body::selected(&body))
            .unwrap()
            .objects()
            .len(),
        file_body::selected(&body).as_slice().len()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_material_checks_all_disclosure_before_io_and_cleans_failed_store_reads() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = MaterialRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x60);
    let mut objects = CountObjects::default();
    let body = body(&[], &mut entropy);
    let old = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(replica_kernel::authority::Role::Viewer),
        vec![old.id()],
        1,
    );
    cache(&mut session, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body.content.clone(),
        &mut entropy,
    );
    let caller = bob.caller(session.kernel().unwrap());
    let checked = check(&mut session, &mut objects, &caller, fact.id(), &key);
    repository.reads.set(0);
    assert!(matches!(
        session.finish_file_recovery_material_check(&objects, &caller, checked),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!(repository.reads.get(), 0);
    let caller = alice.caller(session.kernel().unwrap());
    let checked = check(&mut session, &mut objects, &caller, fact.id(), &key);
    assert!(matches!(
        session.finish_file_recovery_material_check(&objects, &caller, checked),
        Err(IntentError::UnknownDomainIndexKey)
    ));
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut entropy)
        .unwrap();
    for read in 1..=3 {
        let caller = alice.caller(session.kernel().unwrap());
        let checked = check(&mut session, &mut objects, &caller, fact.id(), &key);
        let records = repository.inner.records.borrow().clone();
        let object_reads = objects.reads.get();
        repository.reads.set(0);
        repository.fail.set(Some(read));
        assert!(matches!(
            session.finish_file_recovery_material_check(&objects, &caller, checked),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        ));
        assert_eq!(repository.reads.get(), read);
        assert_eq!(objects.reads.get(), object_reads);
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        assert_eq!(*repository.inner.records.borrow(), records);
        session.recover(&mut entropy).unwrap();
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
fn recovery_closure_replays_into_fresh_kernel_across_rotations_handoffs_and_retired_authors() {
    use peer_workflows::{ControlEvidence, ControlEvidenceKey};
    use protocol_crypto::{DeviceSigner, DeviceSigningKey, HpkeReceivingKey, ManagementSigningKey};
    use protocol_types::control::ControlScope;
    use protocol_types::{EndpointId, IntentNonce};
    use replica_kernel::authority::{DomainChange, Role};
    use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
    use replica_kernel::{
        Appointment, ControlRecord, ControlTransition, DeviceRef, Kernel, Request, SignedRequest,
        Subject,
    };

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let repository = MaterialRepository::default();
    let (mut session, manager) =
        setup_repository_ready(repository.clone(), &[&alice, &bob, &carol], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x60);
    let mut objects = CountObjects::default();
    let alice_caller = alice.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&alice_caller, DOMAIN, &alice.receiving, &mut entropy)
        .unwrap();

    // Admit Bob as Editor and cache the resulting phase secret for Alice.
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let old_body = body(&[b"historical bob body"], &mut entropy);
    let old = retain(&mut session, &bob, vec![], old_body.content, &mut entropy);

    // Bob enrolls a replacement device, hands off his user manager, and retires
    // the original device that authored `old`.
    let bob_next_signing = DeviceSigningKey::generate(&mut entropy).unwrap();
    let bob_next_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let bob_next_mgr =
        ManagementSigningKey::generate(ControlScope::User(bob.subject.user), &mut entropy).unwrap();
    let bob_next_subject = Subject {
        user: bob.subject.user,
        device: bob_next_signing.device_id(),
    };
    let bob_next_reg = DeviceRegistration::sign(
        bob.subject.user,
        EndpointId::from_bytes([0xb2; 32]),
        bob_next_receiving.public_key(),
        &bob_next_signing,
    )
    .unwrap();
    let bob_retire = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![bob_next_reg],
            retire: CanonicalSet::new(vec![bob.subject.device]),
            next_manager: Some(Appointment::new(1, bob_next_subject, &bob_next_mgr).unwrap()),
        },
        2,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(bob_retire)),
            &mut entropy,
        )
        .unwrap();

    // Alice enrolls a replacement device, hands off both Domain and User
    // management to it, and retires her genesis device (which signed DomainGenesis!).
    let alice_next_signing = DeviceSigningKey::generate(&mut entropy).unwrap();
    let alice_next_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let alice_next_user_mgr =
        ManagementSigningKey::generate(ControlScope::User(alice.subject.user), &mut entropy)
            .unwrap();
    let next_domain_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let alice_next_subject = Subject {
        user: alice.subject.user,
        device: alice_next_signing.device_id(),
    };
    let alice_next_reg = DeviceRegistration::sign(
        alice.subject.user,
        EndpointId::from_bytes([0xa2; 32]),
        alice_next_receiving.public_key(),
        &alice_next_signing,
    )
    .unwrap();
    let alice_enroll = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![alice_next_reg],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        3,
    );
    let alice_enroll_id = protocol_types::UserControlId::from_object_id(alice_enroll.object_id());
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(alice_enroll)),
            &mut entropy,
        )
        .unwrap();

    let alice_next_ref = DeviceRef {
        subject: alice_next_subject,
        control: alice_enroll_id,
    };
    let handoff = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Handoff {
            manager: Appointment::new(1, alice_next_subject, &next_domain_mgr).unwrap(),
            host: alice_next_ref,
        },
        vec![],
        4,
    );
    let handoff_id = protocol_types::DomainControlId::from_object_id(handoff.object_id());
    let empty_seal = seal_index(session.kernel().unwrap(), vec![]);
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(handoff)),
            &mut entropy,
        )
        .unwrap();
    session
        .finish_domain(DOMAIN, handoff_id, &empty_seal, &mut entropy)
        .unwrap();

    let alice_retire = user_record(
        &alice,
        alice_enroll_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(
                Appointment::new(1, alice_next_subject, &alice_next_user_mgr).unwrap(),
            ),
        },
        5,
    );
    let alice_retire_id = protocol_types::UserControlId::from_object_id(alice_retire.object_id());
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(alice_retire)),
            &mut entropy,
        )
        .unwrap();

    let alice_next = Actor {
        subject: alice_next_subject,
        device: alice_next_signing,
        receiving: alice_next_receiving,
        genesis: alice.genesis.clone(),
        root: identity_root::RecoveryPhrase::generate(&mut entropy).unwrap(),
        manager: alice_next_user_mgr,
    };
    // Rotate domain phase secrets under `alice_next` + `next_domain_mgr` with a
    // non-empty seal (`old.id()`), referencing both `alice_retire_id` and `bob_retire`.
    make_ready(&mut session, &alice_next, &next_domain_mgr, vec![old.id()]);

    let body_selected = body(&[b"selected", b"selected"], &mut entropy);
    cache(&mut session, &mut objects, &body_selected, &mut entropy);
    let current = retain(
        &mut session,
        &alice_next,
        vec![old.id()],
        body_selected.content.clone(),
        &mut entropy,
    );
    let selected_fact = retain(
        &mut session,
        &alice_next,
        vec![current.id()],
        body_selected.content.clone(),
        &mut entropy,
    );

    // Add a post-`selected` domain rotation and an unrelated Carol device change
    // that must NOT leak into `selected_fact`'s closure.
    make_ready(
        &mut session,
        &alice_next,
        &next_domain_mgr,
        vec![current.id(), selected_fact.id()],
    );
    let post_domain_head = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let carol_extra_signing = DeviceSigningKey::generate(&mut entropy).unwrap();
    let carol_extra_reg = DeviceRegistration::sign(
        carol.subject.user,
        EndpointId::from_bytes([0xc2; 32]),
        [0xc3; 32],
        &carol_extra_signing,
    )
    .unwrap();
    let carol_update = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(carol.subject.user),
                predecessor: carol.genesis.id(),
                term: 0,
                requester: DeviceRef {
                    subject: carol.subject,
                    control: carol.genesis.id(),
                },
                nonce: IntentNonce::from_bytes([6; 32]),
                action: DeviceChanges {
                    enroll: vec![carol_extra_reg],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
            },
            &carol.device,
        )
        .unwrap(),
        DeviceRef {
            subject: carol.subject,
            control: carol.genesis.id(),
        },
        &carol.manager,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(carol_update)),
            &mut entropy,
        )
        .unwrap();

    let caller = alice_next.caller(session.kernel().unwrap());
    let records = repository.inner.records.borrow().clone();
    let checked = check(
        &mut session,
        &mut objects,
        &caller,
        selected_fact.id(),
        &key,
    );
    let object_reads = objects.reads.get();
    repository.reads.set(0);
    let closure = session
        .finish_file_recovery_closure_check(&objects, &caller, checked)
        .unwrap();
    // 1 stable index + 2 phase secrets + 1 settled non-empty seal entry + exact deduplicated control journal entries.
    assert_eq!(closure.seal_proofs().len(), 1);
    assert!(closure.seal_facts().is_empty());
    assert_eq!(
        repository.reads.get(),
        1 + closure.material().phases().len()
            + closure.seal_proofs().len()
            + closure.controls().len()
    );
    assert_eq!(objects.reads.get(), object_reads);
    assert_eq!(*repository.inner.records.borrow(), records);
    assert_eq!(closure.content().version(), selected_fact.id());
    assert_eq!(closure.material().phases().len(), 2);

    let alice_binding = protocol_crypto::RecoveryMaterialBinding {
        user: alice.subject.user,
        profile: IDENTITY_PROFILE,
        public_key: alice.root.recovery_public_key(),
    };
    let cold_verified = closure.verify_historical(alice_binding).unwrap();
    assert_eq!(cold_verified.binding(), alice_binding);
    assert_eq!(cold_verified.target(), target());
    assert_eq!(cold_verified.version(), selected_fact.id());
    assert_eq!(cold_verified.settled_policy(), closure.settled_policy());
    assert_eq!(cold_verified.reader_policy(), closure.reader_policy());
    let mut cold_body = cold_verified
        .open_body_validation(closure.material().index())
        .unwrap();
    while let Some(binding) = cold_body.next_object() {
        cold_body
            .supply(&objects.inner.bytes.borrow()[&binding.object_id])
            .unwrap();
    }
    assert_eq!(
        cold_body.finish().unwrap().objects(),
        closure.content().body().objects()
    );

    let control_keys: Vec<_> = closure
        .controls()
        .iter()
        .map(|item| match item {
            ControlEvidence::UserGenesis(g) => ControlEvidenceKey::User(g.user, g.id()),
            ControlEvidence::UserControl(r) => ControlEvidenceKey::User(
                r.request.body.requester.subject.user,
                protocol_types::UserControlId::from_object_id(r.object_id()),
            ),
            ControlEvidence::UserRecovery(r) => ControlEvidenceKey::User(r.user, r.id()),
            ControlEvidence::DomainGenesis(g) => ControlEvidenceKey::Domain(g.domain, g.id()),
            ControlEvidence::DomainControl(r) => ControlEvidenceKey::Domain(
                DOMAIN,
                protocol_types::DomainControlId::from_object_id(r.object_id()),
            ),
            ControlEvidence::DomainRecovery(r) => ControlEvidenceKey::Domain(r.domain, r.id()),
        })
        .collect();
    assert!(control_keys.contains(&ControlEvidenceKey::User(
        alice.subject.user,
        alice_retire_id
    )));
    assert!(!control_keys.iter().any(|key| matches!(
        key,
        ControlEvidenceKey::User(user, _) if *user == carol.subject.user
    )));
    assert!(
        !control_keys.contains(&ControlEvidenceKey::Domain(DOMAIN, post_domain_head)),
        "later unused domain rotation must not leak into an older version's closure"
    );

    // Replay into a completely empty Kernel: observation-order preservation lets
    // early domain controls signed by `alice.device` succeed before `alice_retire`,
    // and historical authorship succeeds for `bob.device` after `bob_retire`.
    let mut fresh = Kernel::new(&mut Entropy(0x88)).unwrap();
    for control in closure.controls() {
        match control {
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
                fresh
                    .apply_control(&ControlTransition::ObserveDomain(record.clone()))
                    .unwrap();
                if record.request.body.action.seal.is_empty(DOMAIN) {
                    fresh
                        .apply_control(&ControlTransition::FinishDomain {
                            domain: DOMAIN,
                            control: protocol_types::DomainControlId::from_object_id(
                                record.object_id(),
                            ),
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
    assert!(fresh.identity(carol.subject.user).is_err());
    assert_eq!(
        fresh.authority(DOMAIN).unwrap().domain_index_binding(),
        closure.material().index_binding()
    );
    assert!(
        closure
            .material()
            .index()
            .verify_commitment(closure.material().index_binding().commitment)
    );

    let mut expected = vec![old, current, selected_fact];
    expected.sort_by_key(OpenedResourceFact::id);
    let mut opened_facts = std::collections::BTreeMap::new();
    let mut recovered_content = None;
    for (original, expected) in closure.content().facts().iter().zip(&expected) {
        let evidence = fresh
            .historical_fact_evidence(&original.encrypted.header.context)
            .unwrap();
        let phase = closure
            .material()
            .phases()
            .iter()
            .find(|phase| phase.binding() == evidence.source())
            .unwrap();
        let opened =
            OpenedResourceFact::open(original.clone(), phase.binding(), phase.secret()).unwrap();
        assert_eq!(opened, *expected);
        if opened.id() == closure.content().version() {
            let replica_kernel::files::ResourceMetadata::File(version) = &opened.body().metadata
            else {
                panic!("selected version changed resource kind");
            };
            recovered_content = Some(version.content.clone());
        }
        opened_facts.insert(opened.id(), opened);
    }
    while !opened_facts.is_empty() {
        let next_id = *opened_facts
            .iter()
            .find(|(_, fact)| {
                fact.body()
                    .parents
                    .as_slice()
                    .iter()
                    .all(|parent| !opened_facts.contains_key(parent))
            })
            .expect("acyclic content closure")
            .0;
        let opened = opened_facts.remove(&next_id).unwrap();
        fresh.retain_history_candidate(&opened).unwrap();
    }
    let mut validation = replica_kernel::objects::FileBodyClosureValidation::new(
        recovered_content.unwrap().into_root(),
        closure.material().index(),
    )
    .unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&objects.inner.bytes.borrow()[&binding.object_id])
            .unwrap();
    }
    assert_eq!(
        validation.finish().unwrap().objects(),
        closure.content().body().objects()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_closure_checks_disclosure_before_io_and_closes_store_on_corrupt_control_entry() {
    use protocol_types::local::LocalRecordPurpose;

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for missing in [false, true] {
        let repository = MaterialRepository::default();
        let (mut session, manager) =
            setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
        let key = index();
        let mut entropy = Entropy(0x60);
        let mut objects = CountObjects::default();
        let body = body(&[], &mut entropy);
        let old = retain(
            &mut session,
            &alice,
            vec![],
            body.content.clone(),
            &mut entropy,
        );
        set_member_ready(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(replica_kernel::authority::Role::Viewer),
            vec![old.id()],
            1,
        );
        cache(&mut session, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut session,
            &alice,
            vec![old.id()],
            body.content.clone(),
            &mut entropy,
        );

        let bob_caller = bob.caller(session.kernel().unwrap());
        let checked = check(&mut session, &mut objects, &bob_caller, fact.id(), &key);
        repository.reads.set(0);
        assert!(matches!(
            session.finish_file_recovery_closure_check(&objects, &bob_caller, checked),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
        assert_eq!(repository.reads.get(), 0);

        let alice_caller = alice.caller(session.kernel().unwrap());
        session
            .cache_current_domain_index_key(&alice_caller, DOMAIN, &alice.receiving, &mut entropy)
            .unwrap();
        let checked = check(&mut session, &mut objects, &alice_caller, fact.id(), &key);
        // Entry 1 is `alice.genesis`, a transitive dependency of the domain closure.
        let ancestor_entry = store_key().record_id(
            STORE,
            LocalRecordPurpose::SessionEntry,
            &1_u64.to_be_bytes(),
        );
        let saved = if missing {
            repository
                .inner
                .records
                .borrow_mut()
                .remove(&ancestor_entry)
                .unwrap()
        } else {
            let mut records = repository.inner.records.borrow_mut();
            let original = records[&ancestor_entry].clone();
            records.get_mut(&ancestor_entry).unwrap().value.ciphertext[0] ^= 1;
            original
        };

        assert!(
            session
                .finish_file_recovery_closure_check(&objects, &alice_caller, checked)
                .is_err()
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));

        // Restore the entry so recovery succeeds and verify the check's lease was cleaned up.
        repository
            .inner
            .records
            .borrow_mut()
            .insert(ancestor_entry, saved);
        session.recover(&mut entropy).unwrap();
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
fn recovery_closure_verifies_cold_across_co_sealed_siblings_other_resource_seals_and_domain_recovery()
 {
    use protocol_crypto::ManagementSigningKey;
    use protocol_types::control::ControlScope;
    use protocol_types::{IntentNonce, ResourceId};
    use replica_kernel::authority::DomainRecovery;
    use replica_kernel::{
        Appointment, ControlTransition, HistoricalFileRecoveryInput, HistoricalPhaseMaterial,
        verify_historical_file_recovery,
    };

    const OTHER_RESOURCE: ResourceId = ResourceId::from_bytes([0xb1; 32]);

    let alice = Actor::new(10);
    let repository = MaterialRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x70);
    let mut objects = CountObjects::default();

    let caller = alice.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut entropy)
        .unwrap();

    // Phase 1: write `genesis_fact` and a concurrent sibling `sibling_fact` on `RESOURCE`
    // that is NOT an ancestor of `selected`, then seal both together so `seal_facts` is non-empty!
    let base_body = body(&[b"base"], &mut entropy);
    let genesis_fact = retain(
        &mut session,
        &alice,
        vec![],
        base_body.content.clone(),
        &mut entropy,
    );
    let sibling_fact = retain(
        &mut session,
        &alice,
        vec![genesis_fact.id()],
        base_body.content.clone(),
        &mut entropy,
    );
    make_ready(
        &mut session,
        &alice,
        &manager,
        vec![genesis_fact.id(), sibling_fact.id()],
    );

    // Phase 2: write a fact on `OTHER_RESOURCE` and seal ONLY `OTHER_RESOURCE` so `RESOURCE`
    // requires a zero-fact Merkle absence proof on this non-empty `HistorySeal`!
    let other_fact = {
        let kernel = session.kernel().unwrap();
        seal_fact(
            kernel,
            &alice,
            replica_kernel::files::ResourceFact {
                domain: DOMAIN,
                resource: OTHER_RESOURCE,
                profile: PROFILE,
                author: alice.reference(kernel),
                policy: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
                parents: CanonicalSet::new(vec![]),
                metadata: replica_kernel::files::ResourceMetadata::File(
                    replica_kernel::files::FileVersion {
                        content: base_body.content.clone(),
                        adopted_from: None,
                        write_policy: Some(protocol_types::ResourceWritePolicy::DomainEditors),
                    },
                ),
                write_grant: None,
            },
        )
    };
    session
        .retain_history_candidate(other_fact.original(), &mut entropy)
        .unwrap();
    make_ready(&mut session, &alice, &manager, vec![other_fact.id()]);
    let pre_fork_ready = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();

    // Create a domain control fork (two Seal proposals on `pre_fork_ready`) and recover via
    // `DomainRecovery`, then rotate keys and author `selected` descending only from `genesis_fact`.
    let fork_a = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        replica_kernel::authority::DomainChange::Seal,
        vec![genesis_fact.id()],
        0xa1,
    );
    let fork_b = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        replica_kernel::authority::DomainChange::Seal,
        vec![sibling_fact.id()],
        0xa2,
    );
    let fork_a_id = protocol_types::DomainControlId::from_object_id(fork_a.object_id());
    let fork_b_id = protocol_types::DomainControlId::from_object_id(fork_b.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(fork_a)),
            &mut entropy,
        )
        .unwrap();
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(fork_b)),
            &mut entropy,
        )
        .unwrap();

    let recovered_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let domain_recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.subject.user,
            parents: CanonicalSet::new(vec![fork_a_id, fork_b_id]),
            selected: pre_fork_ready,
            manager: Appointment::new(5, alice.subject, &recovered_mgr).unwrap(),
            host: alice.reference(session.kernel().unwrap()),
            nonce: IntentNonce::from_bytes([0xa3; 32]),
            signature: protocol_types::Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::RecoverDomain(Box::new(domain_recovery)),
            &mut entropy,
        )
        .unwrap();
    make_ready(&mut session, &alice, &recovered_mgr, vec![]);

    let selected_body = body(&[b"selected-after-recovery"], &mut entropy);
    cache(&mut session, &mut objects, &selected_body, &mut entropy);
    let selected_fact = retain(
        &mut session,
        &alice,
        vec![genesis_fact.id()],
        selected_body.content.clone(),
        &mut entropy,
    );

    let caller = alice.caller(session.kernel().unwrap());
    let checked = check(
        &mut session,
        &mut objects,
        &caller,
        selected_fact.id(),
        &key,
    );
    let closure = session
        .finish_file_recovery_closure_check(&objects, &caller, checked)
        .unwrap();
    assert_eq!(closure.seal_proofs().len(), 2);
    assert_eq!(closure.seal_proofs()[1].1.facts.as_slice(), &[]);
    assert_eq!(closure.seal_facts().len(), 1);
    assert_eq!(closure.seal_facts()[0].id(), sibling_fact.id());

    let alice_binding = protocol_crypto::RecoveryMaterialBinding {
        user: alice.subject.user,
        profile: IDENTITY_PROFILE,
        public_key: alice.root.recovery_public_key(),
    };
    let verified = closure.verify_historical(alice_binding).unwrap();
    assert_eq!(verified.version(), selected_fact.id());

    // Dropping the co-sealed sibling fact or omitting a non-empty seal proof must fail cold verification.
    let phases: Vec<HistoricalPhaseMaterial<'_>> = closure
        .material()
        .phases()
        .iter()
        .map(|phase| HistoricalPhaseMaterial {
            binding: phase.binding(),
            secret: phase.secret(),
        })
        .collect();
    assert_eq!(
        verify_historical_file_recovery(HistoricalFileRecoveryInput {
            binding: alice_binding,
            target: target(),
            version: selected_fact.id(),
            settled_policy: closure.settled_policy(),
            reader_policy: closure.reader_policy(),
            index_binding: closure.material().index_binding(),
            index: closure.material().index(),
            phases: &phases,
            controls: closure.controls(),
            seal_proofs: closure.seal_proofs(),
            content_facts: closure.content().facts(),
            seal_facts: &[],
        })
        .unwrap_err(),
        RuleError::MissingFact(sibling_fact.id())
    );
    assert!(matches!(
        verify_historical_file_recovery(HistoricalFileRecoveryInput {
            binding: alice_binding,
            target: target(),
            version: selected_fact.id(),
            settled_policy: closure.settled_policy(),
            reader_policy: closure.reader_policy(),
            index_binding: closure.material().index_binding(),
            index: closure.material().index(),
            phases: &phases,
            controls: closure.controls(),
            seal_proofs: &closure.seal_proofs()[..1],
            content_facts: closure.content().facts(),
            seal_facts: closure.seal_facts(),
        }),
        Err(RuleError::NonClosedSeal)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_closure_verifies_viewer_history_grants_and_pending_seal_paths_while_blocking_unauthorized_readers()
 {
    use replica_kernel::{
        HistoricalFileRecoveryInput, HistoricalPhaseMaterial, verify_historical_file_recovery,
    };

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = MaterialRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x80);
    let mut objects = CountObjects::default();

    let old_policy = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let body_old = body(&[b"old"], &mut entropy);
    let old = retain(
        &mut session,
        &alice,
        vec![],
        body_old.content.clone(),
        &mut entropy,
    );

    // Admit Bob as Viewer in the next phase, sealing `old`.
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(replica_kernel::authority::Role::Viewer),
        vec![old.id()],
        1,
    );
    let body_selected = body(&[b"selected-for-viewer"], &mut entropy);
    cache(&mut session, &mut objects, &body_selected, &mut entropy);
    let selected_fact = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body_selected.content.clone(),
        &mut entropy,
    );

    let alice_caller = alice.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&alice_caller, DOMAIN, &alice.receiving, &mut entropy)
        .unwrap();
    let bob_caller = bob.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&bob_caller, DOMAIN, &bob.receiving, &mut entropy)
        .unwrap();

    // Even if Alice exports a valid closure, Bob cannot re-verify it under Bob's binding
    // without a settled `GrantHistory` for `old_policy`!
    let alice_checked = check(
        &mut session,
        &mut objects,
        &alice_caller,
        selected_fact.id(),
        &key,
    );
    let alice_closure = session
        .finish_file_recovery_closure_check(&objects, &alice_caller, alice_checked)
        .unwrap();
    let bob_binding = protocol_crypto::RecoveryMaterialBinding {
        user: bob.subject.user,
        profile: IDENTITY_PROFILE,
        public_key: bob.root.recovery_public_key(),
    };
    let alice_phases: Vec<HistoricalPhaseMaterial<'_>> = alice_closure
        .material()
        .phases()
        .iter()
        .map(|phase| HistoricalPhaseMaterial {
            binding: phase.binding(),
            secret: phase.secret(),
        })
        .collect();
    assert!(matches!(
        verify_historical_file_recovery(HistoricalFileRecoveryInput {
            binding: bob_binding,
            target: target(),
            version: selected_fact.id(),
            settled_policy: alice_closure.settled_policy(),
            reader_policy: alice_closure.reader_policy(),
            index_binding: alice_closure.material().index_binding(),
            index: alice_closure.material().index(),
            phases: &alice_phases,
            controls: alice_closure.controls(),
            seal_proofs: alice_closure.seal_proofs(),
            content_facts: alice_closure.content().facts(),
            seal_facts: alice_closure.seal_facts(),
        }),
        Err(RuleError::NotAuthorized)
    ));

    // Settle `GrantHistory` for Bob and cache the granted historical secret for Bob.
    super::grant_history(&mut session, &alice, &manager, &bob, old_policy);
    let grant_control = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let bob_caller = bob.caller(session.kernel().unwrap());
    session
        .cache_historical_phase_secret(
            &bob_caller,
            DOMAIN,
            grant_control,
            &bob.receiving,
            &mut entropy,
        )
        .unwrap();

    // Add a later unused rotation and verify Bob's closure stops at `grant_control`.
    make_ready(&mut session, &alice, &manager, vec![selected_fact.id()]);
    let unused_later_head = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();

    let bob_caller = bob.caller(session.kernel().unwrap());
    let bob_checked = check(
        &mut session,
        &mut objects,
        &bob_caller,
        selected_fact.id(),
        &key,
    );
    let bob_closure = session
        .finish_file_recovery_closure_check(&objects, &bob_caller, bob_checked)
        .unwrap();
    assert_eq!(bob_closure.settled_policy(), grant_control);
    assert_eq!(bob_closure.reader_policy(), grant_control);
    assert!(!bob_closure.controls().iter().any(|item| item.key()
        == Some(peer_workflows::ControlEvidenceKey::Domain(
            DOMAIN,
            unused_later_head
        ))));
    bob_closure.verify_historical(bob_binding).unwrap();

    // Author `pending_fact` on `alice.device`, enroll `alice_next`, hand off `DOMAIN` to
    // `alice_next` (empty seal), propose a PENDING `Seal` claiming `pending_fact`, and then
    // retire `alice.device` so qualifying `pending_fact` strictly requires `pending_proof`!
    let pending_fact = retain(
        &mut session,
        &alice,
        vec![selected_fact.id()],
        body_selected.content.clone(),
        &mut entropy,
    );
    use protocol_crypto::DeviceSigner;

    let alice_next_dev = protocol_crypto::DeviceSigningKey::generate(&mut entropy).unwrap();
    let alice_next_recv = protocol_crypto::HpkeReceivingKey::generate(&mut entropy).unwrap();
    let alice_next_subject = replica_kernel::Subject {
        user: alice.subject.user,
        device: alice_next_dev.device_id(),
    };
    let alice_next_user_mgr = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::User(alice.subject.user),
        &mut entropy,
    )
    .unwrap();
    let next_user_appointment =
        replica_kernel::Appointment::new(1, alice_next_subject, &alice_next_user_mgr).unwrap();
    let enroll_next = user_record(
        &alice,
        alice.genesis.id(),
        replica_kernel::identity::DeviceChanges {
            enroll: vec![
                replica_kernel::identity::DeviceRegistration::sign(
                    alice.subject.user,
                    protocol_types::EndpointId::from_bytes([0xd1; 32]),
                    alice_next_recv.public_key(),
                    &alice_next_dev,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        0xd2,
    );
    let enroll_next_id = protocol_types::UserControlId::from_object_id(enroll_next.object_id());
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveUser(Box::new(enroll_next)),
            &mut entropy,
        )
        .unwrap();

    let next_domain_mgr = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::Domain(DOMAIN),
        &mut entropy,
    )
    .unwrap();
    let alice_next_ref = session
        .kernel()
        .unwrap()
        .identity(alice.subject.user)
        .unwrap()
        .current_device(alice_next_subject.device)
        .unwrap()
        .reference();
    let handoff = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        replica_kernel::authority::DomainChange::Handoff {
            manager: replica_kernel::Appointment::new(1, alice_next_subject, &next_domain_mgr)
                .unwrap(),
            host: alice_next_ref,
        },
        vec![],
        0xd3,
    );
    let handoff_id = protocol_types::DomainControlId::from_object_id(handoff.object_id());
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveDomain(Box::new(handoff)),
            &mut entropy,
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            handoff_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut entropy,
        )
        .unwrap();

    let alice_next = Actor {
        subject: alice_next_subject,
        device: alice_next_dev,
        receiving: alice_next_recv,
        genesis: alice.genesis.clone(),
        root: identity_root::RecoveryPhrase::generate(&mut entropy).unwrap(),
        manager: alice_next_user_mgr,
    };
    let pending_seal_index = seal_index(session.kernel().unwrap(), vec![pending_fact.id()]);
    let pending_record = domain_record(
        session.kernel().unwrap(),
        &alice_next,
        &next_domain_mgr,
        replica_kernel::authority::DomainChange::Seal,
        vec![pending_fact.id()],
        0xd4,
    );
    let pending_control =
        protocol_types::DomainControlId::from_object_id(pending_record.object_id());
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveDomain(Box::new(pending_record)),
            &mut entropy,
        )
        .unwrap();
    let pending_proof = pending_seal_index.prove(RESOURCE);
    let proofs = [(pending_control, pending_proof)];

    let retire_alice = user_record(
        &alice,
        enroll_next_id,
        replica_kernel::identity::DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(next_user_appointment),
        },
        0xd5,
    );
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveUser(Box::new(retire_alice)),
            &mut entropy,
        )
        .unwrap();

    // Without `proofs`, `pending_fact` (authored by retired `alice.device`) cannot qualify!
    let bob_caller = bob.caller(session.kernel().unwrap());
    assert!(
        session
            .open_file_body_check(
                &mut objects,
                &bob_caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: pending_fact.id(),
                    proofs: &[],
                },
                &key,
            )
            .is_err()
    );

    // With `proofs`, `pending_fact` qualifies and exports a cold-verifiable closure with
    // `settled_policy == handoff_id` and `reader_policy == pending_control`!
    let mut pending_check = session
        .open_file_body_check(
            &mut objects,
            &bob_caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: pending_fact.id(),
                proofs: &proofs,
            },
            &key,
        )
        .unwrap();
    while session
        .check_file_body(&objects, &bob_caller, &mut pending_check)
        .unwrap()
        .is_some()
    {}
    let pending_closure = session
        .finish_file_recovery_closure_check(&objects, &bob_caller, pending_check)
        .unwrap();
    assert_eq!(pending_closure.settled_policy(), handoff_id);
    assert_eq!(pending_closure.reader_policy(), pending_control);
    let verified_pending = pending_closure.verify_historical(bob_binding).unwrap();
    assert_eq!(verified_pending.version(), pending_fact.id());
}

struct FailAtDrawEntropy {
    seed: u8,
    draws: usize,
    fail_on: Option<usize>,
}

impl protocol_crypto::EntropySource for FailAtDrawEntropy {
    fn fill_256_bits(
        &mut self,
        output: &mut [u8; 32],
    ) -> Result<(), protocol_crypto::EntropyUnavailable> {
        let next = self.draws + 1;
        if self.fail_on == Some(next) {
            self.draws = next;
            return Err(protocol_crypto::EntropyUnavailable);
        }
        self.draws = next;
        output.fill(self.seed);
        self.seed = self.seed.wrapping_add(1);
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn session_seals_recovery_bundle_without_root_phrase_and_phrase_cold_restores_across_rotations_co_seals_and_pending_seals()
 {
    use identity_root::RecoveryPhrase;
    use peer_workflows::open_file_recovery_bundle_with_phrase;
    use protocol_crypto::{CryptoError, DeviceSigner};
    use protocol_types::BackupId;
    use protocol_types::codec::WireValue;
    use protocol_types::recovery::{EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1};
    use replica_kernel::RecoveryBundleReadStep;

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let bob_user = bob.subject.user;
    let bob_words = bob.root.expose_words().as_str().to_owned();
    let carol_words = carol.root.expose_words().as_str().to_owned();

    let repository = MaterialRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let key = index();
    let mut entropy = Entropy(0x88);
    let mut objects = CountObjects::default();

    let old_policy = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let body_old = body(&[b"old"], &mut entropy);
    let old = retain(
        &mut session,
        &alice,
        vec![],
        body_old.content.clone(),
        &mut entropy,
    );
    let body_sibling = body(&[b"sibling"], &mut entropy);
    let sibling = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body_sibling.content.clone(),
        &mut entropy,
    );

    // Admit Bob as Viewer in phase 2 while co-sealing `old` and `sibling`.
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob_user,
        Some(replica_kernel::authority::Role::Viewer),
        vec![old.id(), sibling.id()],
        1,
    );

    let body_multi = body(&[b"chunk-0:", b"\x00\xff", b":chunk-2"], &mut entropy);
    cache(&mut session, &mut objects, &body_multi, &mut entropy);
    let selected_fact = retain(
        &mut session,
        &alice,
        vec![old.id()],
        body_multi.content.clone(),
        &mut entropy,
    );

    super::grant_history(&mut session, &alice, &manager, &bob, old_policy);
    let grant_control = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();

    let alice_caller_initial = alice.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(
            &alice_caller_initial,
            DOMAIN,
            &alice.receiving,
            &mut entropy,
        )
        .unwrap();
    let bob_caller = bob.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&bob_caller, DOMAIN, &bob.receiving, &mut entropy)
        .unwrap();
    session
        .cache_historical_phase_secret(
            &bob_caller,
            DOMAIN,
            grant_control,
            &bob.receiving,
            &mut entropy,
        )
        .unwrap();

    let alice_checked = check(
        &mut session,
        &mut objects,
        &alice_caller_initial,
        selected_fact.id(),
        &key,
    );
    let alice_closure = session
        .finish_file_recovery_closure_check(&objects, &alice_caller_initial, alice_checked)
        .unwrap();

    let bob_checked = check(
        &mut session,
        &mut objects,
        &bob_caller,
        selected_fact.id(),
        &key,
    );
    let bob_closure = session
        .finish_file_recovery_closure_check(&objects, &bob_caller, bob_checked)
        .unwrap();
    assert_eq!(bob_closure.seal_facts().len(), 1);
    assert_eq!(bob_closure.seal_facts()[0].id(), sibling.id());

    // Prepare a pending-seal version authored by `alice.device`, hand off to `alice_next`,
    // propose pending `Seal`, and retire `alice.device`.
    let pending_fact = retain(
        &mut session,
        &alice,
        vec![selected_fact.id()],
        body_multi.content.clone(),
        &mut entropy,
    );
    let alice_next_dev = protocol_crypto::DeviceSigningKey::generate(&mut entropy).unwrap();
    let alice_next_recv = protocol_crypto::HpkeReceivingKey::generate(&mut entropy).unwrap();
    let alice_next_subject = replica_kernel::Subject {
        user: alice.subject.user,
        device: alice_next_dev.device_id(),
    };
    let alice_next_user_mgr = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::User(alice.subject.user),
        &mut entropy,
    )
    .unwrap();
    let enroll_next = user_record(
        &alice,
        alice.genesis.id(),
        replica_kernel::identity::DeviceChanges {
            enroll: vec![
                replica_kernel::identity::DeviceRegistration::sign(
                    alice.subject.user,
                    protocol_types::EndpointId::from_bytes([0xe1; 32]),
                    alice_next_recv.public_key(),
                    &alice_next_dev,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        0xe2,
    );
    let enroll_next_id = protocol_types::UserControlId::from_object_id(enroll_next.object_id());
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveUser(Box::new(enroll_next)),
            &mut entropy,
        )
        .unwrap();

    let next_domain_mgr = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::Domain(DOMAIN),
        &mut entropy,
    )
    .unwrap();
    let alice_next_ref = session
        .kernel()
        .unwrap()
        .identity(alice.subject.user)
        .unwrap()
        .current_device(alice_next_subject.device)
        .unwrap()
        .reference();
    let handoff = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        replica_kernel::authority::DomainChange::Handoff {
            manager: replica_kernel::Appointment::new(1, alice_next_subject, &next_domain_mgr)
                .unwrap(),
            host: alice_next_ref,
        },
        vec![],
        0xe3,
    );
    let handoff_id = protocol_types::DomainControlId::from_object_id(handoff.object_id());
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveDomain(Box::new(handoff)),
            &mut entropy,
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            handoff_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut entropy,
        )
        .unwrap();

    let alice_next = Actor {
        subject: alice_next_subject,
        device: alice_next_dev,
        receiving: alice_next_recv,
        genesis: alice.genesis.clone(),
        root: RecoveryPhrase::generate(&mut entropy).unwrap(),
        manager: alice_next_user_mgr,
    };
    let pending_seal_index = seal_index(
        session.kernel().unwrap(),
        vec![selected_fact.id(), pending_fact.id()],
    );
    let pending_record = domain_record(
        session.kernel().unwrap(),
        &alice_next,
        &next_domain_mgr,
        replica_kernel::authority::DomainChange::Seal,
        vec![selected_fact.id(), pending_fact.id()],
        0xe4,
    );
    let pending_control =
        protocol_types::DomainControlId::from_object_id(pending_record.object_id());
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveDomain(Box::new(pending_record)),
            &mut entropy,
        )
        .unwrap();
    let pending_proof = pending_seal_index.prove(RESOURCE);
    let proofs = [(pending_control, pending_proof)];

    let retire_alice = user_record(
        &alice,
        enroll_next_id,
        replica_kernel::identity::DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(
                replica_kernel::Appointment::new(1, alice_next.subject, &alice_next.manager)
                    .unwrap(),
            ),
        },
        0xe5,
    );
    session
        .apply_control(
            replica_kernel::ControlTransition::ObserveUser(Box::new(retire_alice)),
            &mut entropy,
        )
        .unwrap();

    let bob_caller = bob.caller(session.kernel().unwrap());
    let mut pending_check = session
        .open_file_body_check(
            &mut objects,
            &bob_caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: pending_fact.id(),
                proofs: &proofs,
            },
            &key,
        )
        .unwrap();
    while session
        .check_file_body(&objects, &bob_caller, &mut pending_check)
        .unwrap()
        .is_some()
    {}
    let pending_closure = session
        .finish_file_recovery_closure_check(&objects, &bob_caller, pending_check)
        .unwrap();

    // Drop Bob's root phrase from online test state before sealing!
    let Actor {
        subject: bob_subject,
        device: bob_device,
        root: bob_root,
        ..
    } = bob;
    drop(bob_root);

    let alice_next_caller = alice_next.caller(session.kernel().unwrap());
    let backup_settled = BackupId::from_bytes([0xb1; 32]);
    let backup_pending = BackupId::from_bytes([0xb2; 32]);
    let records_snapshot = repository.inner.records.borrow().clone();
    repository.reads.set(0);

    // 1. Guard checks must reject BEFORE consuming entropy or touching the repository!
    let mut guard_rng = FailAtDrawEntropy {
        seed: 0x30,
        draws: 0,
        fail_on: None,
    };
    assert!(matches!(
        session.seal_file_recovery_bundle(
            &alice_next_caller,
            backup_settled,
            &bob_closure,
            &mut guard_rng,
        ),
        Err(IntentError::Rule(RuleError::WrongSubject))
    ));
    assert!(matches!(
        session.seal_file_recovery_bundle(
            &alice_caller_initial,
            backup_settled,
            &alice_closure,
            &mut guard_rng,
        ),
        Err(IntentError::Rule(RuleError::DeviceRetired))
    ));
    assert_eq!(guard_rng.draws, 0);
    assert_eq!(repository.reads.get(), 0);

    session.lock().unwrap();
    assert!(matches!(
        session.seal_file_recovery_bundle(
            &bob_caller,
            backup_settled,
            &bob_closure,
            &mut guard_rng,
        ),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    let bob_caller_unlocked = session.unlock(bob_subject, &bob_device).unwrap();
    assert!(matches!(
        session.seal_file_recovery_bundle(
            &bob_caller,
            backup_settled,
            &bob_closure,
            &mut guard_rng,
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(guard_rng.draws, 0);

    // Trigger `RecoveryRequired` via a failed protected read, verify sealing is blocked with 0 entropy, then recover.
    let mut bad_checked = session
        .open_file_body_check(
            &mut objects,
            &bob_caller_unlocked,
            replica_kernel::FileReadRequest {
                target: target(),
                version: selected_fact.id(),
                proofs: &proofs,
            },
            &key,
        )
        .unwrap();
    while session
        .check_file_body(&objects, &bob_caller_unlocked, &mut bad_checked)
        .unwrap()
        .is_some()
    {}
    repository.fail.set(Some(1));
    assert!(
        session
            .finish_file_recovery_material_check(&objects, &bob_caller_unlocked, bad_checked)
            .is_err()
    );
    assert!(matches!(
        session.seal_file_recovery_bundle(
            &bob_caller_unlocked,
            backup_settled,
            &bob_closure,
            &mut guard_rng,
        ),
        Err(IntentError::RecoveryRequired)
    ));
    assert_eq!(guard_rng.draws, 0);
    session.recover(&mut entropy).unwrap();
    assert!(matches!(
        session.seal_file_recovery_bundle(
            &bob_caller_unlocked,
            backup_settled,
            &bob_closure,
            &mut guard_rng,
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(guard_rng.draws, 0);
    let bob_caller_recovered = session
        .kernel()
        .unwrap()
        .authenticate(bob_subject, &bob_device)
        .unwrap();
    repository.reads.set(0);

    // 2. Each of the 3 entropy draws failing returns `EntropyUnavailable` cleanly with 0 repo IO.
    for fail_draw in 1..=3 {
        let mut fail_rng = FailAtDrawEntropy {
            seed: 0x40,
            draws: 0,
            fail_on: Some(fail_draw),
        };
        assert!(matches!(
            session.seal_file_recovery_bundle(
                &bob_caller_recovered,
                backup_settled,
                &bob_closure,
                &mut fail_rng,
            ),
            Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
        ));
        assert_eq!(fail_rng.draws, fail_draw);
    }
    assert_eq!(repository.reads.get(), 0);
    assert_eq!(*repository.inner.records.borrow(), records_snapshot);

    // 3. Seal settled + pending bundles using only online `RecoveryPublicKey` (0 repo IO), then drop live session!
    let settled_bundle = session
        .seal_file_recovery_bundle(
            &bob_caller_recovered,
            backup_settled,
            &bob_closure,
            &mut guard_rng,
        )
        .unwrap();
    assert_eq!(guard_rng.draws, 3);
    let pending_bundle = session
        .seal_file_recovery_bundle(
            &bob_caller_recovered,
            backup_pending,
            &pending_closure,
            &mut guard_rng,
        )
        .unwrap();
    assert_eq!(guard_rng.draws, 6);
    assert_eq!(repository.reads.get(), 0);
    assert_eq!(*repository.inner.records.borrow(), records_snapshot);

    let profile = bob_closure.protocol_profile();
    let settled_wire = settled_bundle.to_canonical_bytes();
    let pending_wire = pending_bundle.to_canonical_bytes();
    drop(session);
    drop(repository);

    // 4. Cold disaster recovery ceremony from 24-word phrase + ciphertext objects alone!
    let restored_bob_phrase = RecoveryPhrase::import(&bob_words, "").unwrap();
    let wrong_phrase = RecoveryPhrase::import(&carol_words, "").unwrap();
    let settled_bundle = EncryptedRecoveryBundleV1::from_canonical_bytes(&settled_wire).unwrap();
    let pending_bundle = EncryptedRecoveryBundleV1::from_canonical_bytes(&pending_wire).unwrap();
    let settled_ctx = RecoveryEnvelopeContextV1 {
        user: bob_user,
        backup: backup_settled,
        profile,
    };
    let pending_ctx = RecoveryEnvelopeContextV1 {
        user: bob_user,
        backup: backup_pending,
        profile,
    };

    assert!(matches!(
        open_file_recovery_bundle_with_phrase(
            &wrong_phrase,
            IDENTITY_PROFILE,
            &settled_ctx,
            &settled_bundle,
        ),
        Err(IntentError::Rule(RuleError::WrongSubject))
    ));
    assert!(matches!(
        open_file_recovery_bundle_with_phrase(
            &restored_bob_phrase,
            protocol_types::IdentityProfileId::from_bytes([0xd8; 32]),
            &settled_ctx,
            &settled_bundle,
        ),
        Err(IntentError::Rule(RuleError::WrongScope))
    ));
    assert!(matches!(
        open_file_recovery_bundle_with_phrase(
            &restored_bob_phrase,
            IDENTITY_PROFILE,
            &pending_ctx,
            &settled_bundle,
        ),
        Err(IntentError::Crypto(CryptoError::EnvelopeMismatch))
    ));

    for (ctx, bundle, expected_version) in [
        (&settled_ctx, &settled_bundle, selected_fact.id()),
        (&pending_ctx, &pending_bundle, pending_fact.id()),
    ] {
        let opened = open_file_recovery_bundle_with_phrase(
            &restored_bob_phrase,
            IDENTITY_PROFILE,
            ctx,
            bundle,
        )
        .unwrap();
        assert_eq!(opened.version(), expected_version);
        assert_eq!(opened.body_objects(), &selected(&body_multi));

        let mut body_check = opened.open_body_check().unwrap();
        while body_check.step(&objects).unwrap().is_some() {}
        let verified_body = body_check.finish().unwrap();
        assert_eq!(verified_body.version(), expected_version);

        let mut full = opened.open_full_reader().unwrap();
        let mut restored_full = Vec::new();
        loop {
            match full.step(&objects).unwrap() {
                RecoveryBundleReadStep::Manifest => {}
                RecoveryBundleReadStep::Fragment(frag) => {
                    restored_full.extend_from_slice(frag.as_bytes());
                }
                RecoveryBundleReadStep::Complete => break,
            }
        }
        full.finish().unwrap();
        assert_eq!(restored_full, b"chunk-0:\x00\xff:chunk-2");

        let mut cross_chunk = opened.open_range_reader(6..12).unwrap();
        let mut restored_slice = Vec::new();
        loop {
            match cross_chunk.step(&objects).unwrap() {
                RecoveryBundleReadStep::Manifest => {}
                RecoveryBundleReadStep::Fragment(frag) => {
                    restored_slice.extend_from_slice(frag.as_bytes());
                }
                RecoveryBundleReadStep::Complete => break,
            }
        }
        cross_chunk.finish().unwrap();
        assert_eq!(restored_slice, b"0:\x00\xff:c");
    }
}
