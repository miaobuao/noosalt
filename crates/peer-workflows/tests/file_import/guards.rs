use protocol_crypto::{DeviceSigner, DeviceSigningKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::{Appointment, ControlTransition, Subject};

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn import_recovery_is_private_and_never_revives_domain_or_retired_device_qualification() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, _) = setup(&[&alice, &bob]);
    let original_author = bob.reference(session.kernel().unwrap());
    let owner = handle(&session, &bob);
    let other = handle(&session, &alice);
    assert!(matches!(
        session.kernel().unwrap().open_read(
            &bob.caller(session.kernel().unwrap()),
            DOMAIN,
            RESOURCE,
            &[]
        ),
        Err(RuleError::NotAuthorized)
    ));
    session
        .begin_file_import(&owner, IMPORT, &range_input(&index()), &mut Entropy(0x50))
        .unwrap();
    session
        .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0x60))
        .unwrap();
    session
        .finish_file_import(&owner, IMPORT, &mut Entropy(0x70))
        .unwrap();
    assert_eq!(
        session.file_import_status(&other, IMPORT),
        Err(IntentError::UnknownFileImport)
    );
    assert_eq!(session.file_import_ids(&other).unwrap().count(), 0);
    let mut objects = TestObjects::default();
    assert_eq!(
        session.advance_pending_file_import(&mut objects, &other, &mut NoEntropy),
        Ok(None)
    );
    let next = DeviceSigningKey::generate(&mut Entropy(0x71)).unwrap();
    let next_subject = Subject {
        user: bob.subject.user,
        device: next.device_id(),
    };
    let manager =
        ManagementSigningKey::generate(ControlScope::User(bob.subject.user), &mut Entropy(0x72))
            .unwrap();
    let retirement = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x73; 32]),
                    [0x74; 32],
                    &next,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![bob.subject.device]),
            next_manager: Some(Appointment::new(1, next_subject, &manager).unwrap()),
        },
        3,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retirement)),
            &mut Entropy(0x75),
        )
        .unwrap();
    assert_eq!(
        session.file_import_status(&owner, IMPORT).unwrap().received,
        BYTES.len() as u64
    );
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let kernel = session.kernel().unwrap();
    assert!(matches!(
        kernel.authenticate(bob.subject, &bob.device),
        Err(RuleError::DeviceRetired)
    ));
    let current = kernel.authenticate(next_subject, &next).unwrap();
    assert!(matches!(
        kernel.open_read(&current, DOMAIN, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    let owner = kernel
        .authenticate_local_work(original_author, &bob.device)
        .unwrap();
    let mut foreign = TestObjects {
        namespace: Some(LocalStoreId::from_bytes([0xff; 32])),
        ..objects.clone()
    };
    assert_eq!(
        session.advance_file_import(&mut foreign, &owner, IMPORT, &mut NoEntropy),
        Err(IntentError::InvalidStore)
    );
    assert_eq!(objects.publications.get(), 0);
    session.lock().unwrap();
    session.recover(&mut Entropy(0xa0)).unwrap();
    assert!(matches!(
        session.file_import_status(&owner, IMPORT),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    assert!(matches!(
        session.read_file_import_result(&mut objects, &owner, IMPORT),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    session.unlock(alice.subject, &alice.device).unwrap();
    assert!(matches!(
        session.file_import_status(&owner, IMPORT),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let owner = session
        .kernel()
        .unwrap()
        .authenticate_local_work(original_author, &bob.device)
        .unwrap();
    assert_eq!(
        session.file_import_status(&owner, IMPORT).unwrap().origin,
        range_origin()
    );
    drain(&mut session, &mut objects, &owner, &mut Entropy(0xb0));
    assert_body(&session, &mut objects, &owner, BYTES);
    let piece = session
        .object_work_status(&owner, ObjectWorkId::for_file_import(IMPORT, 0))
        .unwrap();
    assert_eq!(piece.base, range_origin().base());
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_rolled_back_or_corrupt_checkpoints_do_not_recover_from_published_objects_alone() {
    let alice = Actor::new(10);
    for corruption in 0..3 {
        let (session, _) = setup(&[&alice]);
        let repository = session.into_repository();
        let mut session =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90))
                .unwrap();
        let owner = handle(&session, &alice);
        session
            .begin_file_import(&owner, IMPORT, &input(&index()), &mut Entropy(0x50))
            .unwrap();
        let key = import_key(alice.subject, IMPORT);
        let original = repository.records.borrow()[&key].clone();
        session
            .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0x60))
            .unwrap();
        session
            .finish_file_import(&owner, IMPORT, &mut Entropy(0x70))
            .unwrap();
        let mut objects = TestObjects::default();
        drain(&mut session, &mut objects, &owner, &mut Entropy(0xa0));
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
                    .ciphertext[0] ^= 1;
            }
        }
        assert!(session.file_import_status(&owner, IMPORT).is_err());
        assert!(ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xb0)).is_err());
        assert_eq!(objects.bytes.borrow().len(), 2);
    }
}
