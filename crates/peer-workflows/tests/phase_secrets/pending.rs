use super::*;

pub(super) fn pending_rotation(
    session: &mut ResourceSession<impl Repository>,
    alice: &Actor,
    manager: &ManagementSigningKey,
) -> Zeroizing<[u8; 32]> {
    let kernel = session.kernel().unwrap();
    let prepared = kernel
        .prepare_key_distribution(
            &alice.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x60; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(0x60),
        )
        .unwrap();
    let expected = Zeroizing::new(*prepared.secret().expose_secret());
    let record = domain_record(
        kernel,
        alice,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        vec![FactId::from_object_id(ObjectId::from_bytes([0x61; 32]))],
        0x60,
    );
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x62),
        )
        .unwrap();
    expected
}

pub(super) fn assert_output_blocked(session: &ResourceSession<impl Repository>, alice: &Actor) {
    let kernel = session.kernel().unwrap();
    let caller = alice.caller(kernel);
    assert!(matches!(
        kernel.open_phase_secret_handle(&caller, DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        kernel.open_key_publication(&caller, DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::Rule(RuleError::WaitingSeal))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_material_opens_metadata_without_completing_seals_or_output_after_cold_replay() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, manager) = setup_ready(&[&alice, &bob]);
    let repository = TestRepository::default();
    let (mut receiver, _) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
    sender
        .retain_history_candidate(root.original(), &mut Entropy(0x50))
        .unwrap();
    let evidence = seal_index(sender.kernel().unwrap(), vec![root.id()]);
    let kernel = sender.kernel().unwrap();
    let prepared = kernel
        .prepare_key_distribution(
            &alice.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x60; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(0x60),
        )
        .unwrap();
    let expected = Zeroizing::new(*prepared.secret().expose_secret());
    let record = domain_record(
        kernel,
        &alice,
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        vec![root.id()],
        0x60,
    );
    let control = DomainControlId::from_object_id(record.object_id());
    for session in [&mut sender, &mut receiver] {
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record.clone())),
                &mut Entropy(0x62),
            )
            .unwrap();
    }
    sender
        .finish_domain(DOMAIN, control, &evidence, &mut Entropy(0x63))
        .unwrap();
    let child = file(sender.kernel().unwrap(), &alice, vec![root.id()], 2);
    receiver
        .retain_history_candidate(root.original(), &mut Entropy(0x64))
        .unwrap();
    assert_eq!(
        receiver.retain_history_candidate(child.original(), &mut FailAfter(0, Entropy(0))),
        Err(IntentError::UnknownPhaseSecret)
    );
    let caller = alice.caller(receiver.kernel().unwrap());
    assert_output_blocked(&receiver, &alice);
    assert_eq!(
        receiver.cache_current_phase_secret(
            &caller,
            DOMAIN,
            &alice.receiving,
            &mut FailAfter(0, Entropy(0)),
        ),
        Err(IntentError::Rule(RuleError::WaitingSeal))
    );
    let status = receiver
        .cache_current_phase_material(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x65))
        .unwrap();
    let records = repository.records.borrow().clone();
    assert_eq!(
        receiver.cache_current_phase_material(
            &caller,
            DOMAIN,
            &bob.receiving,
            &mut FailAfter(0, Entropy(0)),
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::EnvelopeMismatch
        )))
    );
    assert_eq!(
        receiver.cache_current_phase_material(
            &caller,
            DOMAIN,
            &alice.receiving,
            &mut FailAfter(0, Entropy(0)),
        ),
        Ok(status.clone())
    );
    assert_eq!(*repository.records.borrow(), records);
    receiver
        .retain_history_candidate(child.original(), &mut Entropy(0x66))
        .unwrap();
    assert_output_blocked(&receiver, &alice);
    drop(receiver.into_repository());
    let mut receiver =
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x67)).unwrap();
    assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
    assert_output_blocked(&receiver, &alice);
    assert_eq!(
        receiver.cache_current_phase_material(
            &caller,
            DOMAIN,
            &alice.receiving,
            &mut FailAfter(0, Entropy(0)),
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    let caller = alice.caller(receiver.kernel().unwrap());
    assert_eq!(
        receiver.cache_current_phase_material(
            &caller,
            DOMAIN,
            &alice.receiving,
            &mut FailAfter(0, Entropy(0)),
        ),
        Ok(status.clone())
    );
    receiver
        .finish_domain(DOMAIN, control, &evidence, &mut Entropy(0x68))
        .unwrap();
    let handle = receiver
        .kernel()
        .unwrap()
        .open_phase_secret_handle(&caller, DOMAIN)
        .unwrap();
    assert_eq!(
        receiver
            .load_phase_secret(&caller, &handle)
            .unwrap()
            .expose_secret(),
        &*expected
    );
    assert_eq!(
        repository.records.borrow()[&material_key(&status.binding)],
        records[&material_key(&status.binding)]
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_receipt_recovers_both_commit_outcomes_without_restoring_output() {
    let alice = Actor::new(10);
    for fault_kind in [Fault::BeforeCommit, Fault::AfterCommit] {
        let fault = Rc::new(Cell::new(None));
        let repository = TestRepository::default();
        let (mut session, manager) = setup_repository_ready(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let expected = pending_rotation(&mut session, &alice, &manager);
        let caller = alice.caller(session.kernel().unwrap());
        fault.set(Some(fault_kind));
        assert!(
            session
                .cache_current_phase_material(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x65))
                .is_err()
        );
        session.recover(&mut Entropy(0x66)).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        let status = session
            .cache_current_phase_material(
                &caller,
                DOMAIN,
                &alice.receiving,
                &mut FailAfter(0, Entropy(0)),
            )
            .unwrap();
        assert_output_blocked(&session, &alice);
        drop(session.into_repository());
        let session =
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x67)).unwrap();
        let kernel = session.kernel().unwrap();
        let evidence = kernel
            .phase_material_evidence(&alice.caller(kernel), DOMAIN)
            .unwrap();
        assert_eq!(evidence.binding, &status.binding);
        assert_eq!(
            evidence.decrypt(&alice.receiving).unwrap().expose_secret(),
            &*expected
        );
        assert_output_blocked(&session, &alice);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn material_preflight_rejects_nonmembers_forks_stale_plans_and_lock_before_private_key_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for mode in 0..4 {
        let reads = Rc::new(Cell::new(0));
        let repository = TestRepository::default();
        let (mut session, manager) = setup_repository_ready(
            CountRepository {
                inner: repository.clone(),
                reads: reads.clone(),
                order: None,
            },
            &[&alice, &bob],
            0xf0,
        );
        let extra_alice = DeviceSigningKey::generate(&mut Entropy(0x61)).unwrap();
        if mode == 2 {
            let enroll_extra = user_record(
                &alice,
                alice.genesis.id(),
                DeviceChanges {
                    enroll: vec![
                        DeviceRegistration::sign(
                            alice.subject.user,
                            EndpointId::from_bytes([0x61; 32]),
                            [0x62; 32],
                            &extra_alice,
                        )
                        .unwrap(),
                    ],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
                0x61,
            );
            session
                .apply_control(
                    ControlTransition::ObserveUser(Box::new(enroll_extra)),
                    &mut Entropy(0x62),
                )
                .unwrap();
        }
        let fork = domain_record(
            session.kernel().unwrap(),
            &alice,
            &manager,
            DomainChange::Seal,
            vec![FactId::from_object_id(ObjectId::from_bytes([0x61; 32]))],
            0x63,
        );
        pending_rotation(&mut session, &alice, &manager);
        let caller = if mode == 0 {
            bob.caller(session.kernel().unwrap())
        } else {
            alice.caller(session.kernel().unwrap())
        };
        let expected = match mode {
            0 => RuleError::NotAuthorized,
            1 => {
                session
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(fork)),
                        &mut Entropy(0x64),
                    )
                    .unwrap();
                RuleError::ControlFork
            }
            2 => {
                let change = user_record(
                    &alice,
                    alice.reference(session.kernel().unwrap()).control,
                    DeviceChanges {
                        enroll: vec![],
                        retire: CanonicalSet::new(vec![extra_alice.device_id()]),
                        next_manager: None,
                    },
                    0x65,
                );
                session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(change)),
                        &mut Entropy(0x66),
                    )
                    .unwrap();
                RuleError::StaleGeneration
            }
            _ => {
                session.lock().unwrap();
                RuleError::Locked
            }
        };
        let before_reads = reads.get();
        let records = repository.records.borrow().clone();
        assert_eq!(
            session.cache_current_phase_material_with_stored_key(
                &caller,
                DOMAIN,
                &mut FailAfter(0, Entropy(0)),
            ),
            Err(IntentError::Rule(expected))
        );
        assert_eq!(reads.get(), before_reads);
        assert_eq!(*repository.records.borrow(), records);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_recipient_material_does_not_admit_a_pending_member_even_after_replay() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, manager) = setup_ready(&[&alice, &bob]);
    let repository = TestRepository::default();
    let (mut receiver, _) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let member = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        vec![],
        0x50,
    );
    let member_id = DomainControlId::from_object_id(member.object_id());
    for session in [&mut sender, &mut receiver] {
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(member.clone())),
                &mut Entropy(0x51),
            )
            .unwrap();
    }
    sender
        .finish_domain(
            DOMAIN,
            member_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x52),
        )
        .unwrap();
    let kernel = sender.kernel().unwrap();
    let prepared = kernel
        .prepare_key_distribution(
            &alice.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x60; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(0x60),
        )
        .unwrap();
    let record = domain_record(
        kernel,
        &alice,
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        vec![],
        0x60,
    );
    receiver
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x62),
        )
        .unwrap();
    for replayed in [false, true] {
        if replayed {
            receiver = ResourceSession::open(
                receiver.into_repository(),
                STORE,
                store_key(),
                &mut Entropy(0x64),
            )
            .unwrap();
        }
        let caller = bob.caller(receiver.kernel().unwrap());
        receiver
            .cache_current_phase_material(&caller, DOMAIN, &bob.receiving, &mut Entropy(0x63))
            .unwrap();
        let kernel = receiver.kernel().unwrap();
        assert_eq!(
            kernel.authority(DOMAIN).unwrap().can_read(bob.subject.user),
            Err(RuleError::NotAuthorized)
        );
        assert!(matches!(
            kernel.open_read(&caller, DOMAIN, RESOURCE, &[]),
            Err(RuleError::NotAuthorized)
        ));
        assert!(matches!(
            receiver.open_crypto_ready(&caller, DOMAIN),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
    }
}
