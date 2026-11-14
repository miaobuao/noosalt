use super::*;

struct FailAfter {
    remaining: usize,
    entropy: Entropy,
}

impl resource_crypto::EntropySource for FailAfter {
    fn fill_256_bits(
        &mut self,
        output: &mut [u8; 32],
    ) -> Result<(), resource_crypto::EntropyUnavailable> {
        use resource_crypto::EntropyUnavailable;
        self.remaining = self.remaining.checked_sub(1).ok_or(EntropyUnavailable)?;
        self.entropy.fill_256_bits(output)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_corrupt_and_wrong_index_contexts_do_not_advance_validation_or_admit_a_fact() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
    let root = content.root_id();
    let child = objects.inner.bytes.borrow()[&root]
        .header
        .storage_children
        .as_slice()[0];
    let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(Some(root))
    );
    let original = objects.inner.bytes.borrow_mut().remove(&child).unwrap();
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Err(IntentError::MissingFileObject(child))
    );
    let mut corrupt = original.clone();
    corrupt.ciphertext[0] ^= 1;
    objects.inner.bytes.borrow_mut().insert(child, corrupt);
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Err(IntentError::Object(ObjectError::Crypto(
            CryptoError::ObjectMismatch
        )))
    );
    objects.inner.bytes.borrow_mut().insert(child, original);
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(Some(child))
    );
    service
        .cancel_file_commit(&mut session, validation)
        .unwrap();
    let wrong = DomainIndexKey::from_bytes(DOMAIN, [0xff; 32]);
    let prepared = service
        .prepare_admission(
            &mut session,
            &caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x91),
        )
        .unwrap();
    let reads = objects.reads.get();
    let recoveries = objects.recoveries;
    assert!(matches!(
        service.begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &wrong,
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::IndexCommitmentMismatch
        )))
    ));
    assert_eq!(objects.reads.get(), reads);
    assert_eq!(objects.recoveries, recoveries);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn even_empty_bodies_require_the_genesis_index_before_object_recovery_or_a_lease() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let content = cache_body(&mut session, &mut objects, &key, b"", &mut entropy);
    let root = content.root_id();
    let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
    let wrong = DomainIndexKey::from_bytes(DOMAIN, [0xff; 32]);
    let recoveries = objects.recoveries;
    let generation = session.retention().unwrap().generation();
    assert!(matches!(
        service.begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &wrong
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::IndexCommitmentMismatch
        )))
    ));
    assert_eq!(objects.reads.get(), 0);
    assert_eq!(objects.recoveries, recoveries);
    assert_eq!(session.retention().unwrap().generation(), generation);
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&CanonicalSet::new(vec![root]))
            .unwrap()
            .objects()
            .len(),
        1
    );
    assert_eq!(
        service.observe(&session, &caller, OPERATION).unwrap().stage,
        FileOperationStage::Planned
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lost_metadata_receipts_keep_the_exact_fact_result_and_original_protection_atomic() {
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
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
        let root = content.root_id();
        let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
        let fact = prepared.fact().id();
        let mut validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        while service
            .advance_file_commit(&session, &objects, &caller, &mut validation)
            .unwrap()
            .is_some()
        {}
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert!(matches!(
            service.commit_validated_file(
                &mut session,
                &mut objects,
                &caller,
                validation,
                &mut entropy
            ),
            Err(IntentError::Repository(_))
        ));
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        let cold = ResourceSession::open(repository, STORE, store_key(), &mut entropy).unwrap();
        let fresh = alice.caller(cold.kernel().unwrap());
        let status = service.observe(&cold, &fresh, OPERATION).unwrap();
        assert_eq!(status.metadata, committed.then_some(fact));
        assert_eq!(cold.retention().unwrap().is_protected(root), committed);
        session.recover(&mut entropy).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(
            service
                .observe(&session, &caller, OPERATION)
                .unwrap()
                .metadata,
            Some(fact)
        );
        assert!(session.retention().unwrap().is_protected(root));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn object_recovery_and_entropy_failures_never_acknowledge_a_body_or_leave_an_unowned_lease() {
    let alice = Actor::new(10);
    for seam in 0_usize..5 {
        let (mut session, _) = setup_ready(&[&alice]);
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
        let root = content.root_id();
        let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
        if seam == 0 {
            objects.inner.fault.set(Some(Fault::RecoveryBarrier));
            assert!(matches!(
                service.begin_file_commit(
                    &mut session,
                    &mut objects,
                    &caller,
                    OPERATION,
                    prepared,
                    &key
                ),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            ));
            assert!(!session.retention().unwrap().is_protected(root));
            continue;
        }
        let mut validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        while service
            .advance_file_commit(&session, &objects, &caller, &mut validation)
            .unwrap()
            .is_some()
        {}
        if seam == 1 {
            objects.inner.fault.set(Some(Fault::RecoveryBarrier));
        }
        let result = service.commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut FailAfter {
                remaining: seam.saturating_sub(2),
                entropy: Entropy(0x80),
            },
        );
        if seam == 1 {
            assert_eq!(
                result,
                Err(IntentError::Repository(RepositoryError::Unavailable))
            );
        } else {
            assert_eq!(
                result,
                Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
            );
        }
        if seam <= 2 {
            assert!(!session.retention().unwrap().is_protected(root));
            assert_eq!(
                service.observe(&session, &caller, OPERATION).unwrap().stage,
                FileOperationStage::Planned
            );
        } else {
            assert!(matches!(
                session.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            session.recover(&mut entropy).unwrap();
            let caller = alice.caller(session.kernel().unwrap());
            assert_eq!(
                service.observe(&session, &caller, OPERATION).unwrap().stage,
                FileOperationStage::MetadataCommitted
            );
            assert!(session.retention().unwrap().is_protected(root));
        }
    }
}
