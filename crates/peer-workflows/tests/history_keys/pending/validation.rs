use protocol_crypto::{DeviceSigningKey, ManagementSigningKey};
use replica_kernel::authority::DomainRecovery;

use super::*;

#[cfg(target_os = "linux")]
#[path = "validation/durable.rs"]
mod durable;

fn uncompleted<R: Repository>(
    repository: R,
    alice: &Actor,
    bob: &Actor,
    fixture: &Fixture,
) -> (ResourceSession<R>, ManagementSigningKey) {
    let (mut session, manager) = setup_repository(repository, &[alice, bob], 0xf0);
    for transition in observations(fixture) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x80))
            .unwrap();
    }
    (session, manager)
}

fn cache(
    session: &mut ResourceSession<impl Repository>,
    bob: &Actor,
    fixture: &Fixture,
    entropy: &mut impl EntropySource,
) -> Result<peer_workflows::PhaseSecretStatus, IntentError> {
    let caller = bob.caller(session.kernel()?);
    session.cache_historical_phase_secret(&caller, DOMAIN, fixture.grant, &bob.receiving, entropy)
}

fn assert_closed(session: &mut ResourceSession<impl Repository>, bob: &Actor, fixture: &Fixture) {
    assert_pending(session, bob, false);
    let caller = bob.caller(session.kernel().unwrap());
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .open_read(&caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant),
        Err(RuleError::NotAuthorized)
    ));
    assert!(
        !session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(fixture.candidate.id())
    );
}

fn complete(session: &mut ResourceSession<impl Repository>, fixture: &Fixture) {
    for transition in fixture.transitions.iter().skip(1).step_by(2) {
        let ControlTransition::FinishDomain {
            domain,
            control,
            facts,
        } = transition
        else {
            unreachable!()
        };
        if session
            .kernel()
            .unwrap()
            .authority(*domain)
            .unwrap()
            .is_control_ready(*control)
            .unwrap()
        {
            session
                .finish_domain(
                    *domain,
                    *control,
                    &seal_index(
                        session.kernel().unwrap(),
                        facts.iter().map(SignedResourceFact::id).collect(),
                    ),
                    &mut FailAfter(0, Entropy(0x85)),
                )
                .unwrap();
            continue;
        }
        session
            .apply_control(transition.clone(), &mut Entropy(0x85))
            .unwrap();
    }
}

fn resource_proofs(
    kernel: &replica_kernel::Kernel,
    fixture: &Fixture,
) -> Vec<(DomainControlId, protocol_types::seal::ResourceSealProof)> {
    fixture
        .transitions
        .iter()
        .filter_map(|transition| {
            let ControlTransition::FinishDomain { control, facts, .. } = transition else {
                return None;
            };
            if kernel
                .authority(DOMAIN)
                .unwrap()
                .is_control_ready(*control)
                .unwrap()
            {
                return None;
            }
            let index = seal_index(kernel, facts.iter().map(SignedResourceFact::id).collect());
            Some((*control, index.prove(RESOURCE)))
        })
        .collect()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_validation_receipt_breaks_the_old_secret_cycle_without_opening_current_access() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let (mut session, _) = uncompleted(TestRepository::default(), &alice, &bob, &fixture);
    let caller = bob.caller(session.kernel().unwrap());
    session
        .cache_local_private_key(&caller, &bob.receiving, &mut Entropy(0x81))
        .unwrap();
    session
        .apply_control(fixture.transitions[1].clone(), &mut Entropy(0x81))
        .unwrap();
    assert_eq!(
        session.apply_control(fixture.transitions[3].clone(), &mut Entropy(0x81)),
        Err(IntentError::UnknownPhaseSecret)
    );
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let status = session
        .cache_historical_phase_secret_with_stored_key(
            &caller,
            DOMAIN,
            fixture.grant,
            &mut Entropy(0x82),
        )
        .unwrap();
    assert_eq!(status.binding, fixture.source);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_closed(&mut session, &bob, &fixture);
    let mut session = reopen(session);
    assert_closed(&mut session, &bob, &fixture);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    complete(&mut session, &fixture);
    let session = reopen(session);
    let kernel = session.kernel().unwrap();
    let caller = bob.caller(kernel);
    let handle = kernel
        .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
        .unwrap();
    assert!(
        session
            .load_historical_phase_secret(&caller, &handle)
            .unwrap()
            .same_secret(&fixture.secret)
    );
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(
        kernel
            .read_fact(&reader, fixture.candidate.id())
            .unwrap()
            .original(),
        &fixture.candidate
    );
    assert!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(fixture.candidate.id())
    );
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::UnknownPhaseSecret)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn historical_metadata_replays_before_its_policy_seal_without_opening_any_output() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let (mut session, _) = uncompleted(TestRepository::default(), &alice, &bob, &fixture);
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    session
        .retain_history_candidate(&fixture.candidate, &mut Entropy(0x83))
        .unwrap();
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    let mut session = reopen(session);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    assert_closed(&mut session, &bob, &fixture);
    let kernel = session.kernel().unwrap();
    let caller = alice.caller(kernel);
    assert!(matches!(
        kernel.open_read(&caller, DOMAIN, RESOURCE, &[]),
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
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    complete(&mut session, &fixture);
    let session = reopen(session);
    let kernel = session.kernel().unwrap();
    let reader = kernel
        .open_read(&bob.caller(kernel), DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel
            .read_fact(&reader, fixture.candidate.id())
            .unwrap()
            .original(),
        &fixture.candidate
    );
    assert_eq!(kernel.retained_fact_count(), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_metadata_author_and_source_are_checked_before_secret_store_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let reads = Rc::new(Cell::new(0));
    let (mut session, _) = uncompleted(
        CountRepository {
            inner: TestRepository::default(),
            reads: reads.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    let before = reads.get();
    let mut wrong_author = fixture.candidate.clone();
    wrong_author.encrypted.header.context.author = bob.reference(session.kernel().unwrap());
    assert_eq!(
        session.retain_history_candidate(&wrong_author, &mut FailAfter(0, Entropy(0x83))),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    let mut wrong_profile = fixture.candidate.clone();
    wrong_profile.encrypted.header.context.profile = ProtocolProfileId::from_bytes([0xff; 32]);
    assert_eq!(
        session.retain_history_candidate(&wrong_profile, &mut FailAfter(0, Entropy(0x83))),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    assert_eq!(reads.get(), before);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    assert_closed(&mut session, &bob, &fixture);
}

test_cases! {
    pending_metadata_retention_recovers_only_original_observations {
        encryption_log: (0),
        encryption_frontier: (1),
        transaction_before: (2),
        transaction_after: (3),
    }
}

fn pending_metadata_retention_recovers_only_original_observations(mode: usize) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let fault = Rc::new(Cell::new(None));
    let repository = TestRepository::default();
    let (mut session, _) = uncompleted(
        FaultRepository {
            inner: repository.clone(),
            fault: fault.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    let failed = if mode < 2 {
        session.retain_history_candidate(&fixture.candidate, &mut FailAfter(mode, Entropy(0x83)))
    } else {
        fault.set(Some(if mode == 2 {
            Fault::BeforeCommit
        } else {
            Fault::AfterCommit
        }));
        session.retain_history_candidate(&fixture.candidate, &mut Entropy(0x83))
    };
    assert!(failed.is_err());
    assert!(matches!(
        session.kernel(),
        Err(IntentError::RecoveryRequired)
    ));
    session.recover(&mut Entropy(0x90)).unwrap();
    let mut session = reopen(session);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    assert_closed(&mut session, &bob, &fixture);
    let records = repository.records.borrow().clone();
    session
        .retain_history_candidate(&fixture.candidate, &mut FailAfter(0, Entropy(0x84)))
        .unwrap();
    assert_eq!(*repository.records.borrow(), records);
    complete(&mut session, &fixture);
    assert_eq!(reopen(session).kernel().unwrap().retained_fact_count(), 1);
}

test_cases! {
    validation_receipt_recovers_exact_material_with_pending_seals {
        encryption_first: (0),
        encryption_log: (1),
        encryption_frontier: (2),
        transaction_before: (3),
        transaction_after: (4),
    }
}

fn validation_receipt_recovers_exact_material_with_pending_seals(mode: usize) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let fault = Rc::new(Cell::new(None));
    let repository = TestRepository::default();
    let (mut session, _) = uncompleted(
        FaultRepository {
            inner: repository.clone(),
            fault: fault.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    let before = repository.records.borrow().clone();
    let failed = if mode < 3 {
        cache(
            &mut session,
            &bob,
            &fixture,
            &mut FailAfter(mode, Entropy(0x82)),
        )
    } else {
        fault.set(Some(if mode == 3 {
            Fault::BeforeCommit
        } else {
            Fault::AfterCommit
        }));
        cache(&mut session, &bob, &fixture, &mut Entropy(0x82))
    };
    assert!(failed.is_err());
    if mode == 0 {
        assert_eq!(*repository.records.borrow(), before);
    } else {
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        session.recover(&mut Entropy(0x90)).unwrap();
    }
    assert_closed(&mut session, &bob, &fixture);
    let status = cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    assert_eq!(status.binding, fixture.source);
    let before = repository.records.borrow().clone();
    assert_eq!(
        cache(
            &mut session,
            &bob,
            &fixture,
            &mut FailAfter(0, Entropy(0x83))
        ),
        Ok(status)
    );
    assert_eq!(*repository.records.borrow(), before);
    let mut session = reopen(session);
    assert_closed(&mut session, &bob, &fixture);
    complete(&mut session, &fixture);
    assert_eq!(reopen(session).kernel().unwrap().retained_fact_count(), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn material_evidence_is_selected_current_recipient_data_not_membership_or_a_source_query() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let reads = Rc::new(Cell::new(0));
    let (mut session, _) = uncompleted(
        CountRepository {
            inner: TestRepository::default(),
            reads: reads.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    let before = reads.get();
    let caller = alice.caller(session.kernel().unwrap());
    assert!(matches!(
        session.cache_historical_phase_secret_with_stored_key(
            &caller,
            DOMAIN,
            fixture.grant,
            &mut FailAfter(0, Entropy(0x82)),
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    let caller = bob.caller(session.kernel().unwrap());
    assert!(
        session
            .cache_historical_phase_secret_with_stored_key(
                &caller,
                DOMAIN,
                fixture.policy,
                &mut FailAfter(0, Entropy(0x82)),
            )
            .is_err()
    );
    assert_eq!(reads.get(), before);
    session.lock().unwrap();
    assert!(matches!(
        session.cache_historical_phase_secret_with_stored_key(
            &caller,
            DOMAIN,
            fixture.grant,
            &mut FailAfter(0, Entropy(0x82)),
        ),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    assert_eq!(reads.get(), before);
    session.unlock(bob.subject, &bob.device).unwrap();
    let enrolled = DeviceSigningKey::generate(&mut Entropy(0x91)).unwrap();
    let enrolled_subject = Subject {
        user: bob.subject.user,
        device: protocol_crypto::DeviceSigner::device_id(&enrolled),
    };
    let next_bob_mgr =
        ManagementSigningKey::generate(ControlScope::User(bob.subject.user), &mut Entropy(0x94))
            .unwrap();
    let transition = ControlTransition::ObserveUser(Box::new(user_record(
        &bob,
        bob.genesis.id(),
        replica_kernel::identity::DeviceChanges {
            enroll: vec![
                replica_kernel::identity::DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x91; 32]),
                    [0x92; 32],
                    &enrolled,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![bob.subject.device]),
            next_manager: Some(
                replica_kernel::Appointment::new(1, enrolled_subject, &next_bob_mgr).unwrap(),
            ),
        },
        4,
    )));
    session
        .apply_control(transition, &mut Entropy(0x93))
        .unwrap();
    let before = reads.get();
    let caller = session
        .kernel()
        .unwrap()
        .authenticate(enrolled_subject, &enrolled)
        .unwrap();
    assert!(matches!(
        session.cache_historical_phase_secret_with_stored_key(
            &caller,
            DOMAIN,
            fixture.grant,
            &mut FailAfter(0, Entropy(0x82)),
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(reads.get(), before);
}

test_cases! {
    pending_material_cannot_cross_a_fork_removal_or_recovery {
        fork: (0),
        removal: (1),
        recovery: (2),
    }
}

fn pending_material_cannot_cross_a_fork_removal_or_recovery(mode: u8) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let (mut remote, manager) = uncompleted(TestRepository::default(), &alice, &bob, &fixture);
    cache(&mut remote, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    complete(&mut remote, &fixture);
    let change = domain_record(
        remote.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![],
        4,
    );
    let reads = Rc::new(Cell::new(0));
    let (mut session, _) = uncompleted(
        CountRepository {
            inner: TestRepository::default(),
            reads: reads.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    if mode == 2 {
        session
            .apply_control(fixture.transitions[1].clone(), &mut Entropy(0x83))
            .unwrap();
        let kernel = session.kernel().unwrap();
        let key = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x84))
            .unwrap();
        let restore = DomainRecovery::sign(
            DomainRecovery {
                domain: DOMAIN,
                owner: alice.subject.user,
                parents: kernel.authority(DOMAIN).unwrap().heads(),
                selected: fixture.policy,
                manager: replica_kernel::Appointment::new(1, alice.subject, &key).unwrap(),
                host: alice.reference(kernel),
                nonce: IntentNonce::from_bytes([5; 32]),
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            &alice.root,
        )
        .unwrap();
        session
            .apply_control(
                ControlTransition::RecoverDomain(Box::new(restore)),
                &mut Entropy(0x85),
            )
            .unwrap();
    } else {
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(change.clone())),
                &mut Entropy(0x83),
            )
            .unwrap();
        if mode == 0 {
            let mut sibling = change.request.body;
            sibling.action.change = DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Editor),
            };
            sibling.nonce = IntentNonce::from_bytes([5; 32]);
            let sibling = ControlRecord::sign(
                SignedRequest::sign(sibling, &alice.device).unwrap(),
                alice.reference(session.kernel().unwrap()),
                &manager,
            )
            .unwrap();
            session
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(sibling)),
                    &mut Entropy(0x84),
                )
                .unwrap();
        }
    }
    let before = reads.get();
    let caller = bob.caller(session.kernel().unwrap());
    assert!(
        session
            .cache_historical_phase_secret_with_stored_key(
                &caller,
                DOMAIN,
                fixture.grant,
                &mut FailAfter(0, Entropy(0x86)),
            )
            .is_err()
    );
    assert_eq!(reads.get(), before);
}

test_cases! {
    validation_receipt_rejects_poisoned_envelopes_before_even_an_existing_material_cache {
        no_cache: (false),
        cached: (true),
    }
}

fn validation_receipt_rejects_poisoned_envelopes_before_even_an_existing_material_cache(
    cached: bool,
) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let repository = TestRepository::default();
    let (mut session, manager) = uncompleted(repository.clone(), &alice, &bob, &fixture);
    if cached {
        cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    }
    let DomainChange::GrantHistory { grant } = &fixture.grant_record.request.body.action.change
    else {
        unreachable!()
    };
    let mut poisoned = *grant.clone();
    poisoned.plan.recipients.base = fixture.grant;
    poisoned.plan.recipients.nonce = IntentNonce::from_bytes([0x87; 32]);
    poisoned.envelopes[0] = seal_history_key_envelope(
        &poisoned.plan.context(),
        &poisoned.envelopes[0].recipient,
        &PhaseSecret::from_bytes([0x88; 32]),
        &mut Entropy(0x89),
    )
    .unwrap();
    let mut request = fixture.grant_record.request.body.clone();
    request.predecessor = fixture.grant;
    request.nonce = poisoned.plan.recipients.nonce;
    request.action.change = DomainChange::GrantHistory {
        grant: Box::new(poisoned),
    };
    let record = ControlRecord::sign(
        SignedRequest::sign(request, &alice.device).unwrap(),
        alice.reference(session.kernel().unwrap()),
        &manager,
    )
    .unwrap();
    let grant = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x8a),
        )
        .unwrap();
    let records = repository.records.borrow().clone();
    let caller = bob.caller(session.kernel().unwrap());
    assert!(matches!(
        session.cache_historical_phase_secret(
            &caller,
            DOMAIN,
            grant,
            &bob.receiving,
            &mut FailAfter(0, Entropy(0x8b)),
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::SecretCommitmentMismatch
        )))
    ));
    assert!(
        session
            .cache_historical_phase_secret(
                &caller,
                DOMAIN,
                fixture.grant,
                &alice.receiving,
                &mut FailAfter(0, Entropy(0x8b)),
            )
            .is_err()
    );
    assert_eq!(*repository.records.borrow(), records);
    assert_closed(&mut session, &bob, &fixture);
}

test_cases! {
    cold_pending_receipts_reject_missing_or_replaced_material_before_seal_replay {
        missing: (false),
        replaced: (true),
    }
}

fn cold_pending_receipts_reject_missing_or_replaced_material_before_seal_replay(replaced: bool) {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let repository = TestRepository::default();
    let (mut session, _) = uncompleted(repository.clone(), &alice, &bob, &fixture);
    cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    drop(session.into_repository());
    let key = material_key(&fixture.source);
    if replaced {
        repository
            .records
            .borrow_mut()
            .get_mut(&key)
            .unwrap()
            .value
            .ciphertext[0] ^= 1;
    } else {
        repository.records.borrow_mut().remove(&key);
    }
    assert!(ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn validation_material_cannot_expose_a_fact_while_its_history_grant_is_still_pending() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture_with_seal(&alice, &bob, true);
    let (mut session, _) = uncompleted(TestRepository::default(), &alice, &bob, &fixture);
    cache(&mut session, &bob, &fixture, &mut Entropy(0x82)).unwrap();
    for transition in fixture.transitions.iter().skip(1).step_by(2).take(3) {
        session
            .apply_control(transition.clone(), &mut Entropy(0x83))
            .unwrap();
        session = reopen(session);
        let kernel = session.kernel().unwrap();
        assert!(
            !kernel
                .authority(DOMAIN)
                .unwrap()
                .is_control_ready(fixture.grant)
                .unwrap()
        );
        if kernel
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user)
            .is_err()
        {
            continue;
        }
        let proofs = resource_proofs(kernel, &fixture);
        let caller = bob.caller(kernel);
        let reader = kernel
            .open_read(&caller, DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert_eq!(
            kernel.read_fact(&reader, fixture.candidate.id()),
            Err(RuleError::NotAuthorized)
        );
        assert!(matches!(
            kernel.open_file_read(
                &caller,
                replica_kernel::FileReadRequest {
                    target: ResourceRef {
                        domain: DOMAIN,
                        resource: RESOURCE
                    },
                    version: fixture.candidate.id(),
                    proofs: &proofs
                }
            ),
            Err(RuleError::NotAuthorized)
        ));
        assert!(kernel.file_history(&reader).is_err());
        assert!(
            kernel
                .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
                .is_err()
        );
        let caller = alice.caller(kernel);
        let reader = kernel
            .open_read(&caller, DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert!(kernel.read_fact(&reader, fixture.candidate.id()).is_ok());
        let caller = bob.caller(kernel);
        let mut objects = support::objects::CountObjects::default();
        let index = protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
        assert!(matches!(
            session.open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: ResourceRef {
                        domain: DOMAIN,
                        resource: RESOURCE
                    },
                    version: fixture.candidate.id(),
                    proofs: &proofs
                },
                &index,
                0..1
            ),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
        assert_eq!(objects.reads.get(), 0);
        assert_eq!(objects.recoveries, 0);
    }
    session
        .apply_control(fixture.transitions[7].clone(), &mut Entropy(0x84))
        .unwrap();
    let session = reopen(session);
    let kernel = session.kernel().unwrap();
    let caller = bob.caller(kernel);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(
        kernel
            .read_fact(&reader, fixture.candidate.id())
            .unwrap()
            .original(),
        &fixture.candidate
    );
    assert_eq!(
        kernel.file_history(&reader).unwrap().current(),
        Some(fixture.candidate.id())
    );
}
