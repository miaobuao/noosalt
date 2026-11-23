use super::*;
use protocol_types::seal::HistorySealIndex;
use replica_kernel::authority::DomainRecovery;
use replica_kernel::files::OpenedResourceFact;

struct Chain {
    base: DomainControlId,
    policies: Vec<DomainControlId>,
    evidence: Vec<HistorySealIndex>,
    facts: Vec<OpenedResourceFact>,
    sibling: ControlTransition,
    removal: ControlTransition,
}

fn chain(receiver: &mut ResourceSession<impl Repository>, alice: &Actor, bob: &Actor) -> Chain {
    let (mut sender, manager) = setup_ready(&[alice, bob]);
    let member = domain_record(
        sender.kernel().unwrap(),
        alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        vec![],
        0x40,
    );
    let member_id = DomainControlId::from_object_id(member.object_id());
    {
        let session = &mut sender;
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(member.clone())),
                &mut Entropy(0x41),
            )
            .unwrap();
        session
            .finish_domain(
                DOMAIN,
                member_id,
                &HistorySealIndex::empty(DOMAIN),
                &mut Entropy(0x42),
            )
            .unwrap();
    }
    receiver
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(member)),
            &mut Entropy(0x41),
        )
        .unwrap();
    receiver
        .finish_domain(
            DOMAIN,
            member_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x42),
        )
        .unwrap();
    make_ready(&mut sender, alice, &manager, vec![]);
    make_ready(receiver, alice, &manager, vec![]);
    let base = sender
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let root = file(sender.kernel().unwrap(), alice, vec![], 1);
    sender
        .retain_history_candidate(root.original(), &mut Entropy(0x43))
        .unwrap();
    let sibling = ControlTransition::ObserveDomain(Box::new(domain_record(
        sender.kernel().unwrap(),
        alice,
        &manager,
        DomainChange::Seal,
        vec![root.id()],
        0x44,
    )));
    let mut facts = vec![root];
    let mut policies = vec![];
    let mut evidence = vec![];
    for seed in [0x50, 0x60] {
        let kernel = sender.kernel().unwrap();
        let prepared = kernel
            .prepare_key_distribution(
                &alice.caller(kernel),
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([seed; 32]),
                &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                &mut Entropy(seed),
            )
            .unwrap();
        let index = seal_index(kernel, facts.iter().map(|fact| fact.id()).collect());
        let record = domain_record(
            kernel,
            alice,
            &manager,
            DomainChange::RotateSecret {
                distribution: Box::new(prepared.distribution().clone()),
            },
            facts.iter().map(|fact| fact.id()).collect(),
            seed,
        );
        let policy = DomainControlId::from_object_id(record.object_id());
        sender
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record.clone())),
                &mut Entropy(seed + 1),
            )
            .unwrap();
        receiver
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record)),
                &mut Entropy(seed + 1),
            )
            .unwrap();
        sender
            .finish_domain(DOMAIN, policy, &index, &mut Entropy(seed + 2))
            .unwrap();
        let caller = alice.caller(sender.kernel().unwrap());
        sender
            .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(seed + 3))
            .unwrap();
        let child = file(
            sender.kernel().unwrap(),
            alice,
            vec![facts.last().unwrap().id()],
            seed,
        );
        sender
            .retain_history_candidate(child.original(), &mut Entropy(seed + 3))
            .unwrap();
        facts.push(child);
        policies.push(policy);
        evidence.push(index);
    }
    let removal = ControlTransition::ObserveDomain(Box::new(domain_record(
        sender.kernel().unwrap(),
        alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![],
        0x70,
    )));
    Chain {
        base,
        policies,
        evidence,
        facts,
        sibling,
        removal,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn selected_ancestor_material_fills_intermediate_phase_without_opening_output() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let (mut receiver, _) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let chain = chain(&mut receiver, &alice, &bob);
    receiver
        .retain_history_candidate(chain.facts[0].original(), &mut Entropy(0x80))
        .unwrap();
    let caller = alice.caller(receiver.kernel().unwrap());
    receiver
        .cache_current_phase_material(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x81))
        .unwrap();
    assert_eq!(
        receiver.retain_history_candidate(chain.facts[1].original(), &mut FailAfter(0, Entropy(0))),
        Err(IntentError::UnknownPhaseSecret)
    );
    let status = receiver
        .cache_phase_material_at(
            &caller,
            DOMAIN,
            chain.policies[0],
            &alice.receiving,
            &mut Entropy(0x82),
        )
        .unwrap();
    let records = repository.records.borrow().clone();
    assert_eq!(
        receiver.cache_phase_material_at(
            &caller,
            DOMAIN,
            chain.policies[0],
            &bob.receiving,
            &mut FailAfter(0, Entropy(0))
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::EnvelopeMismatch
        )))
    );
    assert_eq!(
        receiver.cache_phase_material_at(
            &caller,
            DOMAIN,
            chain.policies[0],
            &alice.receiving,
            &mut FailAfter(0, Entropy(0))
        ),
        Ok(status.clone())
    );
    assert_eq!(*repository.records.borrow(), records);
    let kernel = receiver.kernel().unwrap();
    assert_eq!(
        kernel.check_phase_material_observation_at(
            alice.subject,
            chain.policies[1],
            &status.binding
        ),
        Err(RuleError::WrongScope)
    );
    for fact in &chain.facts[1..] {
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x83))
            .unwrap();
    }
    pending::assert_output_blocked(&receiver, &alice);
    receiver = ResourceSession::open(
        receiver.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x84),
    )
    .unwrap();
    pending::assert_output_blocked(&receiver, &alice);
    let caller = alice.caller(receiver.kernel().unwrap());
    assert_eq!(
        receiver.cache_phase_material_at(
            &caller,
            DOMAIN,
            chain.policies[0],
            &alice.receiving,
            &mut FailAfter(0, Entropy(0))
        ),
        Ok(status)
    );
    for (policy, evidence) in chain.policies.iter().zip(&chain.evidence) {
        receiver
            .finish_domain(DOMAIN, *policy, evidence, &mut Entropy(0x85))
            .unwrap();
    }
    let kernel = receiver.kernel().unwrap();
    let handle = kernel.open_phase_secret_handle(&caller, DOMAIN).unwrap();
    receiver.load_phase_secret(&caller, &handle).unwrap();
    let binding = kernel.phase_secret_binding(&handle).unwrap();
    assert_eq!(
        repository.records.borrow()[&material_key(binding)],
        records[&material_key(binding)]
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ancestor_preflight_rejects_cached_material_after_fork_removal_recovery_or_identity_change() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for mode in 0..6 {
        let reads = Rc::new(Cell::new(0));
        let (mut receiver, _) = setup_repository_ready(
            CountRepository {
                inner: TestRepository::default(),
                reads: reads.clone(),
                order: None,
            },
            &[&alice, &bob],
            0xf0,
        );
        let chain = chain(&mut receiver, &alice, &bob);
        let caller = alice.caller(receiver.kernel().unwrap());
        receiver
            .cache_phase_material_at(
                &caller,
                DOMAIN,
                chain.policies[0],
                &alice.receiving,
                &mut Entropy(0x80),
            )
            .unwrap();
        let expected = match mode {
            0 => {
                receiver
                    .apply_control(chain.sibling, &mut Entropy(0x81))
                    .unwrap();
                RuleError::ControlFork
            }
            1 => {
                receiver
                    .apply_control(chain.removal, &mut Entropy(0x81))
                    .unwrap();
                RuleError::NotAuthorized
            }
            2 => {
                let kernel = receiver.kernel().unwrap();
                let key = ManagementSigningKey::generate(
                    ControlScope::Domain(DOMAIN),
                    &mut Entropy(0x82),
                )
                .unwrap();
                let restore = DomainRecovery::sign(
                    DomainRecovery {
                        domain: DOMAIN,
                        owner: alice.subject.user,
                        parents: kernel.authority(DOMAIN).unwrap().heads(),
                        selected: chain.base,
                        manager: Appointment::new(1, alice.subject, &key).unwrap(),
                        host: alice.reference(kernel),
                        nonce: IntentNonce::from_bytes([0x83; 32]),
                        signature: Ed25519Signature::from_bytes([0; 64]),
                    },
                    &alice.root,
                )
                .unwrap();
                receiver
                    .apply_control(
                        ControlTransition::RecoverDomain(Box::new(restore)),
                        &mut Entropy(0x84),
                    )
                    .unwrap();
                RuleError::NotAuthorized
            }
            3 => {
                let device = DeviceSigningKey::generate(&mut Entropy(0x85)).unwrap();
                let new_bob = Subject {
                    user: bob.subject.user,
                    device: device.device_id(),
                };
                let next_bob_mgr = ManagementSigningKey::generate(
                    ControlScope::User(bob.subject.user),
                    &mut Entropy(0x87),
                )
                .unwrap();
                receiver
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(user_record(
                            &bob,
                            bob.genesis.id(),
                            DeviceChanges {
                                enroll: vec![
                                    DeviceRegistration::sign(
                                        bob.subject.user,
                                        EndpointId::from_bytes([0x85; 32]),
                                        [0x86; 32],
                                        &device,
                                    )
                                    .unwrap(),
                                ],
                                retire: CanonicalSet::new(vec![bob.subject.device]),
                                next_manager: Some(
                                    Appointment::new(1, new_bob, &next_bob_mgr).unwrap(),
                                ),
                            },
                            0x85,
                        ))),
                        &mut Entropy(0x86),
                    )
                    .unwrap();
                RuleError::StaleGeneration
            }
            4 => {
                receiver.lock().unwrap();
                RuleError::Locked
            }
            _ => RuleError::NotAuthorized,
        };
        let policy = if mode == 5 {
            DomainControlId::from_object_id(ObjectId::from_bytes([0xee; 32]))
        } else {
            chain.policies[0]
        };
        let before = reads.get();
        assert_eq!(
            receiver.cache_phase_material_at_with_stored_key(
                &caller,
                DOMAIN,
                policy,
                &mut FailAfter(0, Entropy(0))
            ),
            Err(IntentError::Rule(expected)),
            "mode {mode}"
        );
        assert_eq!(reads.get(), before, "mode {mode}");
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ancestor_receipt_recovers_exact_source_and_effect_across_uncertain_commit() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for fault_kind in [Fault::BeforeCommit, Fault::AfterCommit] {
        let fault = Rc::new(Cell::new(None));
        let repository = TestRepository::default();
        let (mut receiver, _) = setup_repository_ready(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        let chain = chain(&mut receiver, &alice, &bob);
        let caller = alice.caller(receiver.kernel().unwrap());
        fault.set(Some(fault_kind));
        assert!(
            receiver
                .cache_phase_material_at(
                    &caller,
                    DOMAIN,
                    chain.policies[0],
                    &alice.receiving,
                    &mut Entropy(0x80),
                )
                .is_err()
        );
        receiver.recover(&mut Entropy(0x81)).unwrap();
        let records = repository.records.borrow().clone();
        let caller = alice.caller(receiver.kernel().unwrap());
        receiver
            .cache_phase_material_at(
                &caller,
                DOMAIN,
                chain.policies[0],
                &alice.receiving,
                &mut FailAfter(0, Entropy(0)),
            )
            .unwrap();
        assert_eq!(*repository.records.borrow(), records);
        receiver = ResourceSession::open(
            receiver.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x82),
        )
        .unwrap();
        pending::assert_output_blocked(&receiver, &alice);
        for fact in &chain.facts[..2] {
            receiver
                .retain_history_candidate(fact.original(), &mut Entropy(0x83))
                .unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sqlite_ancestor_receipt_preserves_exact_source_at_both_process_exit_boundaries() {
    use local_repository::SqliteRepository;
    use std::process::Command;
    use support::durable::{Scratch, assert_no_secrets};

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for committed in [false, true] {
        let scratch = Scratch::new("ancestor-phase-secret");
        let database = scratch.0.join("repository.sqlite");
        let (mut receiver, _) = setup_repository_ready(
            SqliteRepository::create(&database).unwrap(),
            &[&alice, &bob],
            0xf0,
        );
        let chain = chain(&mut receiver, &alice, &bob);
        let policy = chain.policies[0];
        let kernel = receiver.kernel().unwrap();
        let evidence = kernel
            .phase_material_evidence_at(&alice.caller(kernel), DOMAIN, policy)
            .unwrap();
        let binding = evidence.binding.clone();
        let secret = evidence.decrypt(&alice.receiving).unwrap();
        drop(receiver.into_repository());
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "phase_secrets::durable::phase_secret_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_PHASE_DATABASE", &database)
            .env(
                "NOOSALT_TEST_PHASE_COMMITTED",
                if committed { "1" } else { "0" },
            )
            .env(
                "NOOSALT_TEST_PHASE_POLICY",
                policy
                    .object_id()
                    .as_bytes()
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let repository = SqliteRepository::open(&database).unwrap();
        assert_eq!(
            repository.read(material_key(&binding)).unwrap().is_some(),
            committed
        );
        let mut receiver =
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
        pending::assert_output_blocked(&receiver, &alice);
        let caller = alice.caller(receiver.kernel().unwrap());
        if committed {
            receiver
                .cache_phase_material_at(
                    &caller,
                    DOMAIN,
                    policy,
                    &alice.receiving,
                    &mut FailAfter(0, Entropy(0)),
                )
                .unwrap();
        } else {
            receiver
                .cache_phase_material_at(
                    &caller,
                    DOMAIN,
                    policy,
                    &alice.receiving,
                    &mut Entropy(0x91),
                )
                .unwrap();
        }
        for fact in &chain.facts[..2] {
            receiver
                .retain_history_candidate(fact.original(), &mut Entropy(0x92))
                .unwrap();
        }
        drop(receiver.into_repository());
        let receiver = ResourceSession::open(
            SqliteRepository::open(&database).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x93),
        )
        .unwrap();
        pending::assert_output_blocked(&receiver, &alice);
        assert_no_secrets(
            &scratch.0,
            &[
                secret.expose_secret(),
                store_key().expose_secret(),
                &binding.to_canonical_bytes(),
            ],
        );
    }
}
