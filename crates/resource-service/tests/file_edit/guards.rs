use resource_core::authority::Role;
use resource_core::retention::RetentionError;
use resource_core::{Appointment, ControlTransition, Subject};
use resource_types::{EndpointId, ObjectId};

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn removal_lock_recovery_and_wrong_contexts_stop_even_completed_edits_before_body_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for change in 0..4 {
        let (mut session, manager) = setup(&[&alice, &bob]);
        set_member(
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
        let original_author = bob.reference(session.kernel().unwrap());
        let owner = handle(&session, &bob);
        preserve(&mut session, &mut objects, &owner, fact.id(), 2..4, b"XY");
        let caller = bob.caller(session.kernel().unwrap());
        let other = alice.caller(session.kernel().unwrap());
        let reads = objects.reads.get();
        assert!(matches!(
            session.open_file_edit(&mut objects, &other, &owner, IMPORT, &mut NoEntropy),
            Err(IntentError::Rule(RuleError::WrongSubject))
        ));
        objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
        assert!(matches!(
            session.open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy),
            Err(IntentError::InvalidStore)
        ));
        objects.inner.namespace = None;
        assert_eq!(objects.reads.get(), reads);
        let assembly = session
            .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
            .unwrap();
        drain(&mut session, &mut objects, &caller, &owner, &assembly);
        let completed = session.file_edit_status(&owner, IMPORT).unwrap();
        let reads = objects.reads.get();
        assert!(matches!(
            session.advance_file_edit(&mut objects, &other, &owner, &assembly, &mut NoEntropy),
            Err(IntentError::Rule(RuleError::WrongSubject))
        ));
        match change {
            0 => set_member(
                &mut session,
                &alice,
                &manager,
                bob.subject.user,
                None,
                vec![fact.id()],
                2,
            ),
            1 => session.lock().unwrap(),
            2 => session.recover(&mut Entropy(0x90)).unwrap(),
            _ => {
                use resource_core::identity::{DeviceChanges, DeviceRegistration};
                use resource_crypto::{DeviceSigner, DeviceSigningKey, ManagementSigningKey};
                use resource_types::control::ControlScope;
                let mut entropy = Entropy(0x91);
                let next = DeviceSigningKey::generate(&mut entropy).unwrap();
                let subject = Subject {
                    user: bob.subject.user,
                    device: next.device_id(),
                };
                let manager =
                    ManagementSigningKey::generate(ControlScope::User(subject.user), &mut entropy)
                        .unwrap();
                let retirement = user_record(
                    &bob,
                    bob.genesis.id(),
                    DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                subject.user,
                                EndpointId::from_bytes([0x94; 32]),
                                [0x95; 32],
                                &next,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![bob.subject.device]),
                        next_manager: Some(Appointment::new(1, subject, &manager).unwrap()),
                    },
                    3,
                );
                session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(retirement)),
                        &mut entropy,
                    )
                    .unwrap();
            }
        }
        assert!(matches!(
            session.advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut NoEntropy),
            Err(IntentError::Rule(_))
        ));
        assert!(matches!(
            session.finish_file_edit(&objects, &caller, &owner, assembly),
            Err(IntentError::Rule(_))
        ));
        assert_eq!(objects.reads.get(), reads);
        if change == 1 {
            session.unlock(alice.subject, &alice.device).unwrap();
        }
        let owner = session
            .kernel()
            .unwrap()
            .authenticate_local_work(original_author, &bob.device)
            .unwrap();
        assert_eq!(session.file_edit_status(&owner, IMPORT).unwrap(), completed);
        support::imports::assert_body(&session, &mut objects, &owner, b"XY");
        if change == 0 {
            let caller = bob.caller(session.kernel().unwrap());
            assert!(matches!(
                session.open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy),
                Err(IntentError::Rule(RuleError::NotAuthorized))
            ));
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_or_unknown_baselines_do_not_block_preserved_input_or_create_an_assembly() {
    let alice = Actor::new(10);
    for unknown in [false, true] {
        let (mut session, _) = setup(&[&alice]);
        let mut objects = CountObjects::default();
        let fact = baseline(&mut session, &mut objects, &alice, b"abcdef");
        let owner = handle(&session, &alice);
        let version = if unknown {
            FactId::from_object_id(ObjectId::from_bytes([0xff; 32]))
        } else {
            fact.id()
        };
        preserve(
            &mut session,
            &mut objects,
            &owner,
            version,
            1..u64::MAX,
            b"XY",
        );
        let caller = alice.caller(session.kernel().unwrap());
        let reads = objects.reads.get();
        let failed = session.open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy);
        if unknown {
            assert!(
                matches!(failed, Err(IntentError::Rule(RuleError::MissingFact(id))) if id == version)
            );
        } else {
            assert!(matches!(
                failed,
                Err(IntentError::Object(
                    resource_core::objects::ObjectError::InvalidRange
                ))
            ));
        }
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(session.file_edit_ids(&owner).unwrap().count(), 0);
        support::imports::assert_body(&session, &mut objects, &owner, b"XY");
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_rolled_back_or_corrupt_edit_records_never_recover_a_frontier_from_ciphertext_objects() {
    use resource_types::codec::{Encoder, SchemaVersion, WireValue};
    use resource_types::local::LocalRecordPurpose;
    let alice = Actor::new(10);
    for corruption in 0..3 {
        let repository = TestRepository::default();
        let (mut session, _) = setup_repository(repository.clone(), &[&alice], 0xf0);
        let mut objects = CountObjects::default();
        let fact = baseline(&mut session, &mut objects, &alice, b"abcdef");
        let owner = handle(&session, &alice);
        preserve(&mut session, &mut objects, &owner, fact.id(), 2..4, b"XY");
        let caller = alice.caller(session.kernel().unwrap());
        let assembly = session
            .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
            .unwrap();
        let mut locator = Encoder::default();
        locator.array(3);
        SchemaVersion.encode(&mut locator);
        alice.subject.encode(&mut locator);
        IMPORT.encode(&mut locator);
        let key = store_key().record_id(STORE, LocalRecordPurpose::FileEdit, &locator.into_bytes());
        let original = repository.records.borrow()[&key].clone();
        session
            .advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut Entropy(0x70))
            .unwrap();
        match corruption {
            0 => {
                repository.records.borrow_mut().remove(&key);
            }
            1 => {
                repository.records.borrow_mut().insert(key, original);
            }
            _ => {
                repository
                    .records
                    .borrow_mut()
                    .get_mut(&key)
                    .unwrap()
                    .value
                    .ciphertext[0] ^= 1
            }
        }
        let reads = objects.reads.get();
        assert!(
            session
                .advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut NoEntropy)
                .is_err()
        );
        assert_eq!(objects.reads.get(), reads);
        assert!(ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_missing_baseline_piece_retries_the_same_checkpoint_without_losing_private_input_or_protection()
{
    let alice = Actor::new(10);
    let (mut session, _) = setup(&[&alice]);
    let mut objects = CountObjects::default();
    let fact = baseline(&mut session, &mut objects, &alice, b"abcdef");
    let ResourceMetadata::File(version) = &fact.body.metadata else {
        unreachable!()
    };
    let root = version.content.root_id();
    let chunk = objects.inner.bytes.borrow()[&root]
        .header
        .storage_children
        .as_slice()[0];
    let owner = handle(&session, &alice);
    preserve(&mut session, &mut objects, &owner, fact.id(), 2..4, b"XY");
    let unprotected = session
        .retention()
        .unwrap()
        .evaluate(&CanonicalSet::new(vec![root, chunk]))
        .unwrap();
    assert_eq!(unprotected.objects().len(), 2);
    let caller = alice.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
        .unwrap();
    assert!(matches!(
        session.finish_file_edit(&objects, &caller, &owner, assembly),
        Err(IntentError::IncompleteFileEdit)
    ));
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
        .unwrap();
    assert!(matches!(
        session.begin_collection(unprotected, &mut Entropy(0x60)),
        Err(IntentError::Retention(RetentionError::StalePlan))
    ));
    session
        .advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut Entropy(0x70))
        .unwrap();
    let before = session.file_edit_status(&owner, IMPORT).unwrap();
    let held = objects.inner.bytes.borrow_mut().remove(&chunk).unwrap();
    assert_eq!(
        session.advance_file_edit(&mut objects, &caller, &owner, &assembly, &mut NoEntropy),
        Err(IntentError::MissingFileObject(chunk))
    );
    assert_eq!(session.file_edit_status(&owner, IMPORT).unwrap(), before);
    support::imports::assert_body(&session, &mut objects, &owner, b"XY");
    session.cancel_file_edit(assembly).unwrap();
    session.recover(&mut Entropy(0x90)).unwrap();
    let all = CanonicalSet::new(vec![root, chunk]);
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&all)
            .unwrap()
            .objects()
            .len(),
        0
    );
    objects.inner.bytes.borrow_mut().insert(chunk, held);
    let owner = handle(&session, &alice);
    let caller = alice.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut NoEntropy)
        .unwrap();
    drain(&mut session, &mut objects, &caller, &owner, &assembly);
    let result = session
        .finish_file_edit(&objects, &caller, &owner, assembly)
        .unwrap();
    assert_eq!(bytes(&objects, &result), b"abXYef");
}
