use super::*;
use resource_types::EndpointId;

const ENDPOINT: EndpointId = EndpointId::from_bytes([0x85; 32]);

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn product_creation_requires_the_exact_recorded_artifact_and_exposes_only_a_qualified_local_handoff()
 {
    let h = Harness::default();
    let mut session = h.create();
    session
        .begin_user_setup(setup_request(), &mut Entropy(0x90))
        .unwrap();
    let mut cards = CardHost::default();
    let request = session.begin_recovery_material_request().unwrap();
    let material = request.resolve(&mut cards, USER, &mut Entropy(10)).unwrap();
    let calls = h.calls.get();
    assert_eq!(
        session.initialize_user_setup(&material, ENDPOINT, &mut NeverEntropy),
        Err(IntentError::UserSetupConflict)
    );
    assert_eq!(h.calls.get(), calls);
    let material = session
        .complete_recovery_material_request(request, Ok(material), &mut Entropy(0x91))
        .unwrap();
    let receipt = material.receipt();
    let before = h.repository.records.borrow().len();
    let mut host = ResourceHost::from_session(session);
    let identity = host
        .initialize_user_setup(&material, ENDPOINT, &mut Entropy(0x30))
        .unwrap();
    assert_eq!(identity.subject.user, receipt.material.user);
    assert_eq!(h.repository.records.borrow().len(), before + 4);
    host.with_local_device(|session, caller, _| {
        let kernel = session.kernel()?;
        assert_eq!(kernel.caller_subject(caller)?, identity.subject);
        let user = kernel.identity(identity.subject.user)?;
        assert_eq!(user.recovery_public_key(), receipt.material.public_key);
        assert_eq!(
            user.current_device(identity.subject.device)?
                .registration()
                .endpoint,
            ENDPOINT
        );
        Ok(())
    })
    .unwrap();
    let snapshot = h.repository.records.borrow().clone();
    assert_eq!(
        host.initialize_user_setup(&material, ENDPOINT, &mut NeverEntropy),
        Ok(identity)
    );
    assert_eq!(*h.repository.records.borrow(), snapshot);
    let calls = h.calls.get();
    assert_eq!(
        host.initialize_user_setup(
            &material,
            EndpointId::from_bytes([0; 32]),
            &mut NeverEntropy
        ),
        Err(HostError::Session(IntentError::UserSetupConflict))
    );
    let other = RecoveryMaterial::from_persisted_card(
        TARGET,
        RecoveryCard::generate(
            setup_request().operation,
            IDENTITY_PROFILE,
            &mut Entropy(20),
        )
        .unwrap(),
    );
    assert_eq!(
        host.initialize_user_setup(&other, ENDPOINT, &mut NeverEntropy),
        Err(HostError::Session(IntentError::UserSetupConflict))
    );
    assert_eq!(h.calls.get(), calls);
    host.lock().unwrap();
    assert_eq!(
        host.initialize_user_setup(&material, ENDPOINT, &mut NeverEntropy),
        Err(HostError::Locked)
    );
    assert_eq!(h.calls.get(), calls);
    drop((host, material, other, cards));
    let mut host = ResourceHost::new(h.repository(), STORE);
    let attempt = host.begin_user_setup_unlock().unwrap();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            attempt,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut Entropy(0xa0)
        )
        .unwrap()
        .identity,
        Some(identity)
    );
    host.with_local_device(|session, caller, _| {
        assert_eq!(session.kernel()?.caller_subject(caller)?, identity.subject);
        Ok(())
    })
    .unwrap();
    assert_eq!(*h.repository.records.borrow(), snapshot);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_product_creation_entropy_or_commit_failure_keeps_root_approval_and_recovers_only_original_committed_keys()
 {
    for failure in 0..13 {
        let h = Harness::default();
        let mut session = h.create();
        let material = setup_material(&mut session);
        let receipt = material.receipt();
        let before = h.repository.records.borrow().clone();
        if failure >= 11 {
            h.fault.set(Some(if failure == 11 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
        }
        let result = session.initialize_user_setup(
            &material,
            ENDPOINT,
            &mut FailAfter(if failure < 11 { failure } else { 11 }),
        );
        assert!(result.is_err(), "failure {failure} did not reach its seam");
        if failure < 11 {
            assert_eq!(
                result,
                Err(IntentError::Crypto(
                    resource_crypto::CryptoError::EntropyUnavailable
                ))
            );
        } else {
            assert!(matches!(
                result,
                Err(IntentError::Repository(
                    RepositoryError::Unavailable | RepositoryError::OutcomeUnknown
                ))
            ));
        }
        let submitted = h.repository.records.borrow().clone();
        if failure < 9 {
            assert_eq!(submitted, before);
            assert_eq!(session.user_setup_status().unwrap().unwrap().identity, None);
            session
                .initialize_user_setup(&material, ENDPOINT, &mut Entropy(0x60))
                .unwrap();
        } else {
            assert_eq!(
                session.user_setup_status(),
                Err(IntentError::RecoveryRequired)
            );
        }
        drop(material);
        session.recover(&mut Entropy(0xa0)).unwrap();
        let status = session.user_setup_status().unwrap().unwrap();
        assert_eq!(status.material, Some(receipt));
        let identity = status.identity.unwrap();
        assert_eq!(identity.subject.user, receipt.material.user);
        assert_eq!(h.repository.records.borrow().len(), before.len() + 4);
        if failure == 12 {
            assert_eq!(*h.repository.records.borrow(), submitted);
        }
        let snapshot = h.repository.records.borrow().clone();
        drop(session);
        let mut host = ResourceHost::new(h.repository(), STORE);
        let attempt = host.begin_user_setup_unlock().unwrap();
        assert_eq!(
            host.complete_protected_user_setup_unlock(
                attempt,
                ProtectedStoreKey::system_software(STORE, store_key()),
                &mut Entropy(0xb0)
            )
            .unwrap()
            .identity,
            Some(identity)
        );
        host.with_local_device(|session, caller, _| {
            let kernel = session.kernel()?;
            assert_eq!(kernel.caller_subject(caller)?, identity.subject);
            assert_eq!(
                kernel
                    .identity(identity.subject.user)?
                    .current_device(identity.subject.device)?
                    .registration()
                    .endpoint,
                ENDPOINT
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(*h.repository.records.borrow(), snapshot);
    }
}
