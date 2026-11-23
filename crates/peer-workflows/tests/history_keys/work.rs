use peer_workflows::{DomainRotationIntent, HistoryKeyGrantIntent};
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DeviceSigningPurpose, HpkeReceivingKey, ManagementSigner,
    ManagementSigningKey,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::{ControlStatus, Subject};

use super::*;

#[cfg(target_os = "linux")]
#[path = "work/durable.rs"]
mod durable;

const OPERATION: OperationId = OperationId::from_bytes([0x91; 32]);

struct CountDevice<'a> {
    key: &'a DeviceSigningKey,
    calls: Cell<usize>,
    enabled: Cell<bool>,
}

impl DeviceSigner for CountDevice<'_> {
    fn device_id(&self) -> DeviceId {
        self.key.device_id()
    }

    fn sign_device(
        &self,
        purpose: DeviceSigningPurpose,
        body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        if !self.enabled.get() {
            return Err(CryptoError::InvalidSignature);
        }
        self.key.sign_device(purpose, body)
    }
}

struct CountManager<'a>(&'a ManagementSigningKey, Cell<usize>);

impl ManagementSigner for CountManager<'_> {
    fn scope(&self) -> ControlScope {
        self.0.scope()
    }
    fn public_key(&self) -> ManagementKeyId {
        self.0.public_key()
    }
    fn sign_control(&self, body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        self.1.set(self.1.get() + 1);
        self.0.sign_control(body)
    }
    fn prove_possession(&self, body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        self.0.prove_possession(body)
    }
}

fn setup_work<R: Repository>(
    repository: R,
    alice: &Actor,
    bob: &Actor,
    fixture: &Fixture,
) -> ResourceSession<R> {
    let (mut session, _) = setup_repository(repository, &[alice, bob], 0xf0);
    for (position, transition) in fixture.transitions.iter().enumerate() {
        session
            .apply_control(transition.clone(), &mut Entropy(0x80))
            .unwrap();
        if position == 1 || position == 5 {
            let caller = alice.caller(session.kernel().unwrap());
            session
                .cache_current_phase_secret(
                    &caller,
                    DOMAIN,
                    &alice.receiving,
                    &mut Entropy(0x81 + u8::try_from(position).unwrap()),
                )
                .unwrap();
        }
    }
    let caller = alice.caller(session.kernel().unwrap());
    session
        .cache_local_private_key(&caller, &alice.device, &mut Entropy(0x8a))
        .unwrap();
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    session
        .cache_local_private_key(&caller, &manager, &mut Entropy(0x8b))
        .unwrap();
    session
}

fn intent(
    session: &ResourceSession<impl Repository>,
    alice: &Actor,
    bob: &Actor,
    fixture: &Fixture,
) -> HistoryKeyGrantIntent {
    let kernel = session.kernel().unwrap();
    HistoryKeyGrantIntent {
        plan: kernel
            .plan_history_key_grant(
                &alice.caller(kernel),
                DOMAIN,
                fixture.policy,
                &CanonicalSet::new(vec![bob.subject.user]),
                IntentNonce::from_bytes([0x92; 32]),
            )
            .unwrap(),
        seal: protocol_types::seal::HistorySealIndex::empty(DOMAIN),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_work_reuses_original_request_without_material_io_and_only_completed_grant_can_forward() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let mut session = setup_work(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session, &alice, &bob, &fixture);
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let phase = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_phase()
        .unwrap();
    let signer = CountDevice {
        key: &alice.device,
        calls: Cell::new(0),
        enabled: Cell::new(true),
    };
    let status = session
        .prepare_history_key_grant(
            &caller,
            OPERATION,
            request.clone(),
            &signer,
            &mut Entropy(0xa0),
        )
        .unwrap();
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_eq!(status.request, request.digest());
    assert_eq!(status.phase, fixture.source.context.phase);
    let records = repository.records.borrow().clone();
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0xb0),
    )
    .unwrap();
    assert_eq!(
        session.history_key_grant_status(&caller, OPERATION),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    let caller = alice.caller(session.kernel().unwrap());
    signer.enabled.set(false);
    let before = reads.get();
    assert_eq!(
        session.prepare_history_key_grant(
            &caller,
            OPERATION,
            request.clone(),
            &signer,
            &mut FailAfter(0, Entropy(0xa1))
        ),
        Ok(status)
    );
    assert_eq!(
        session.prepare_history_key_grant_with_stored_keys(
            &caller,
            OPERATION,
            request,
            &mut FailAfter(0, Entropy(0xa1))
        ),
        Ok(status)
    );
    assert_eq!(reads.get(), before);
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(*repository.records.borrow(), records);
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let manager = CountManager(&manager, Cell::new(0));
    let record = session
        .issue_prepared_history_key_grant(&caller, OPERATION, &manager, &mut Entropy(0xa2))
        .unwrap();
    let control = DomainControlId::from_object_id(record.object_id());
    assert_eq!(
        status.candidate,
        ObjectId::for_stored_object(&record.request.to_canonical_bytes())
    );
    assert_eq!(manager.1.get(), 1);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .status(),
        ControlStatus::WaitingSeal
    );
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .open_history_key_publication(&caller, DOMAIN, control),
        Err(RuleError::WaitingSeal)
    ));
    let publication = session
        .advance_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xa3))
        .unwrap();
    let DomainChange::GrantHistory { grant } = &record.request.body.action.change else {
        unreachable!()
    };
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .history_key_envelope(&publication, bob.subject)
            .unwrap(),
        &grant.envelopes[0]
    );
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_phase()
            .unwrap(),
        phase
    );
    let records = repository.records.borrow().clone();
    session
        .advance_history_key_grant_with_stored_key(
            &caller,
            OPERATION,
            &mut FailAfter(0, Entropy(0xa4)),
        )
        .unwrap();
    assert_eq!(*repository.records.borrow(), records);
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0xb1),
    )
    .unwrap();
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .history_key_envelope(&publication, bob.subject),
        Err(RuleError::StaleGeneration)
    ));
    let caller = alice.caller(session.kernel().unwrap());
    assert_eq!(
        session.history_key_grant_status(&caller, OPERATION),
        Ok(status)
    );
    let reopened = session
        .advance_history_key_grant_with_stored_key(
            &caller,
            OPERATION,
            &mut FailAfter(0, Entropy(0xa5)),
        )
        .unwrap();
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .history_key_envelope(&reopened, bob.subject)
            .unwrap(),
        &grant.envelopes[0]
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn preparation_and_advancement_faults_recover_the_same_request_without_a_second_secret_or_signature()
 {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let mut baseline = setup_work(TestRepository::default(), &alice, &bob, &fixture);
    let caller = alice.caller(baseline.kernel().unwrap());
    let request = intent(&baseline, &alice, &bob, &fixture);
    let expected = baseline
        .prepare_history_key_grant_with_stored_keys(
            &caller,
            OPERATION,
            request.clone(),
            &mut Entropy(0xa0),
        )
        .unwrap();
    // One original-secret HPKE encapsulation, then the same entry/frontier writes.
    for mode in 0..5 {
        let repository = TestRepository::default();
        let fault = Rc::new(Cell::new(None));
        let mut session = setup_work(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &alice,
            &bob,
            &fixture,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let before = repository.records.borrow().clone();
        let signer = CountDevice {
            key: &alice.device,
            calls: Cell::new(0),
            enabled: Cell::new(true),
        };
        let failed = if mode < 3 {
            session.prepare_history_key_grant(
                &caller,
                OPERATION,
                request.clone(),
                &signer,
                &mut FailAfter(mode, Entropy(0xa0)),
            )
        } else {
            fault.set(Some(if mode == 3 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            session.prepare_history_key_grant(
                &caller,
                OPERATION,
                request.clone(),
                &signer,
                &mut Entropy(0xa0),
            )
        };
        assert!(failed.is_err(), "preparation boundary {mode}");
        if mode == 0 {
            assert_eq!(signer.calls.get(), 0);
            assert_eq!(
                session.history_key_grant_status(&caller, OPERATION),
                Err(IntentError::UnknownOperation)
            );
            assert_eq!(*repository.records.borrow(), before);
        } else {
            assert_eq!(signer.calls.get(), 1);
            signer.enabled.set(false);
            assert!(matches!(
                session.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            session.recover(&mut Entropy(0xb0)).unwrap();
        }
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(
            session.prepare_history_key_grant(
                &caller,
                OPERATION,
                request.clone(),
                &signer,
                &mut Entropy(0xa0)
            ),
            Ok(expected)
        );
        assert_eq!(signer.calls.get(), 1);
        session
            .advance_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xa2))
            .unwrap();
    }
    // Issuance has three encryption seams; completion has two. Neither phase
    // generates a new secret or independently marks the work as completed.
    for mode in 0..9 {
        let remaining = Rc::new(Cell::new(None));
        let mut session = setup_work(
            FaultAtRepository {
                inner: TestRepository::default(),
                remaining: remaining.clone(),
            },
            &alice,
            &bob,
            &fixture,
        );
        let caller = alice.caller(session.kernel().unwrap());
        session
            .prepare_history_key_grant_with_stored_keys(
                &caller,
                OPERATION,
                request.clone(),
                &mut Entropy(0xa0),
            )
            .unwrap();
        let failed = if mode < 5 {
            session.advance_history_key_grant_with_stored_key(
                &caller,
                OPERATION,
                &mut FailAfter(mode, Entropy(0xa2)),
            )
        } else {
            remaining.set(Some((((mode - 5) / 2 + 1) as u64, mode % 2 == 0)));
            session.advance_history_key_grant_with_stored_key(
                &caller,
                OPERATION,
                &mut Entropy(0xa2),
            )
        };
        assert!(failed.is_err(), "advancement boundary {mode}");
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        session.recover(&mut Entropy(0xb0)).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(
            session.history_key_grant_status(&caller, OPERATION),
            Ok(expected)
        );
        session
            .advance_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xc0))
            .unwrap();
        let record = session
            .issue_prepared_history_key_grant_with_stored_key(
                &caller,
                OPERATION,
                &mut FailAfter(0, Entropy(0xc1)),
            )
            .unwrap();
        assert_eq!(
            expected.candidate,
            ObjectId::for_stored_object(&record.request.to_canonical_bytes())
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn approval_drift_and_wrong_work_kind_fail_without_io_and_new_identity_cuts_need_new_approval() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let reads = Rc::new(Cell::new(0));
    let mut session = setup_work(
        CountRepository {
            inner: TestRepository::default(),
            reads: reads.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session, &alice, &bob, &fixture);
    let status = session
        .prepare_history_key_grant_with_stored_keys(
            &caller,
            OPERATION,
            request.clone(),
            &mut Entropy(0xa0),
        )
        .unwrap();
    let before = reads.get();
    for field in 0..9 {
        let mut changed = request.clone();
        match field {
            0 => {
                changed.plan.policy =
                    DomainControlId::from_object_id(ObjectId::from_bytes([0x99; 32]))
            }
            1 => changed.plan.source.distribution = ObjectId::from_bytes([0x99; 32]),
            2 => changed.plan.source.context.phase += 1,
            3 => changed.plan.recipients.base = fixture.policy,
            4 => changed.plan.recipients.nonce = IntentNonce::from_bytes([0x99; 32]),
            5 => changed.plan.recipients.identities.clear(),
            6 => changed.plan.recipients.recipients.clear(),
            7 => {
                changed.plan.source.commitment =
                    protocol_types::envelope::PhaseSecretCommitment::from_bytes([0x99; 32])
            }
            _ => changed.seal = seal_index(session.kernel().unwrap(), vec![fixture.candidate.id()]),
        }
        assert_ne!(changed.digest(), request.digest());
        assert_eq!(
            session.prepare_history_key_grant_with_stored_keys(
                &caller,
                OPERATION,
                changed,
                &mut FailAfter(0, Entropy(0xa1))
            ),
            Err(IntentError::OperationConflict)
        );
    }
    let rotation = DomainRotationIntent {
        domain: DOMAIN,
        base: request.plan.recipients.base,
        profile: PROFILE,
        nonce: request.plan.recipients.nonce,
        seal: protocol_types::seal::HistorySealIndex::empty(DOMAIN),
    };
    assert_eq!(
        session.prepare_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            rotation,
            &mut FailAfter(0, Entropy(0xa1))
        ),
        Err(IntentError::OperationConflict)
    );
    assert_eq!(
        session.domain_rotation_status(&caller, OPERATION),
        Err(IntentError::OperationConflict)
    );
    assert!(matches!(
        session.issue_prepared_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            &mut FailAfter(0, Entropy(0xa1))
        ),
        Err(IntentError::OperationConflict)
    ));
    assert_eq!(reads.get(), before);

    let device = DeviceSigningKey::generate(&mut Entropy(0x94)).unwrap();
    let receiving = HpkeReceivingKey::generate(&mut Entropy(0x95)).unwrap();
    let registration = DeviceRegistration::sign(
        bob.subject.user,
        EndpointId::from_bytes([0x94; 32]),
        receiving.public_key(),
        &device,
    )
    .unwrap();
    let identity = session
        .kernel()
        .unwrap()
        .identity(bob.subject.user)
        .unwrap();
    let new_device = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(bob.subject.user),
                predecessor: identity.current_control().unwrap(),
                term: identity.manager().unwrap().term,
                requester: bob.reference(session.kernel().unwrap()),
                nonce: IntentNonce::from_bytes([0x96; 32]),
                action: DeviceChanges {
                    enroll: vec![registration],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
            },
            &bob.device,
        )
        .unwrap(),
        bob.reference(session.kernel().unwrap()),
        &bob.manager,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(new_device)),
            &mut Entropy(0xa2),
        )
        .unwrap();
    let before = reads.get();
    assert_eq!(
        session.prepare_history_key_grant_with_stored_keys(
            &caller,
            OPERATION,
            request,
            &mut FailAfter(0, Entropy(0xa1))
        ),
        Ok(status)
    );
    assert_eq!(reads.get(), before);
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let manager = CountManager(&manager, Cell::new(0));
    assert!(matches!(
        session.issue_prepared_history_key_grant(&caller, OPERATION, &manager, &mut Entropy(0xa3)),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(manager.1.get(), 0);
    let new_request = intent(&session, &alice, &bob, &fixture);
    assert_eq!(new_request.plan.recipients.recipients.len(), 2);
    assert_eq!(
        session.prepare_history_key_grant_with_stored_keys(
            &caller,
            OPERATION,
            new_request.clone(),
            &mut FailAfter(0, Entropy(0xa1))
        ),
        Err(IntentError::OperationConflict)
    );
    let new_id = OperationId::from_bytes([0x98; 32]);
    session
        .prepare_history_key_grant_with_stored_keys(
            &caller,
            new_id,
            new_request,
            &mut Entropy(0xa4),
        )
        .unwrap();
    let publication = session
        .advance_history_key_grant_with_stored_key(&caller, new_id, &mut Entropy(0xa5))
        .unwrap();
    session
        .kernel()
        .unwrap()
        .history_key_envelope(
            &publication,
            Subject {
                user: bob.subject.user,
                device: device.device_id(),
            },
        )
        .unwrap();
    let session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0xb0),
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    assert_eq!(
        session.history_key_grant_status(&caller, OPERATION),
        Ok(status)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_seal_waits_on_original_control_and_later_removal_never_resumes_forwarding() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let repository = TestRepository::default();
    let mut session = setup_work(repository.clone(), &alice, &bob, &fixture);
    let caller = alice.caller(session.kernel().unwrap());
    let candidate = file(session.kernel().unwrap(), &alice, vec![], 0x93);
    let mut request = intent(&session, &alice, &bob, &fixture);
    request.seal = seal_index(session.kernel().unwrap(), vec![candidate.id()]);
    let status = session
        .prepare_history_key_grant_with_stored_keys(&caller, OPERATION, request, &mut Entropy(0xa0))
        .unwrap();
    assert!(
        matches!(session.advance_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xa1)), Err(IntentError::Rule(RuleError::MissingFact(id))) if id == candidate.id())
    );
    let record = session
        .issue_prepared_history_key_grant_with_stored_key(
            &caller,
            OPERATION,
            &mut FailAfter(0, Entropy(0xa2)),
        )
        .unwrap();
    let control = DomainControlId::from_object_id(record.object_id());
    assert_eq!(
        status.candidate,
        ObjectId::for_stored_object(&record.request.to_canonical_bytes())
    );
    assert!(
        !session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .is_control_ready(control)
            .unwrap()
    );
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .open_history_key_publication(&caller, DOMAIN, control),
        Err(RuleError::WaitingSeal)
    ));
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0xb0),
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    assert_eq!(
        session.history_key_grant_status(&caller, OPERATION),
        Ok(status)
    );
    session
        .retain_history_candidate(candidate.original(), &mut Entropy(0xa3))
        .unwrap();
    let publication = session
        .advance_history_key_grant_with_stored_key(&caller, OPERATION, &mut Entropy(0xa4))
        .unwrap();
    session
        .kernel()
        .unwrap()
        .history_key_envelope(&publication, bob.subject)
        .unwrap();
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        None,
        vec![],
        0x95,
    );
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .history_key_envelope(&publication, bob.subject),
        Err(RuleError::StaleGeneration)
    ));
    let records = repository.records.borrow().clone();
    assert!(matches!(
        session.advance_history_key_grant_with_stored_key(
            &caller,
            OPERATION,
            &mut FailAfter(0, Entropy(0xa5))
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .open_history_key_publication(&caller, DOMAIN, control),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(*repository.records.borrow(), records);
    assert_eq!(
        session.history_key_grant_status(&bob.caller(session.kernel().unwrap()), OPERATION),
        Err(IntentError::UnknownOperation)
    );
    session.lock().unwrap();
    assert_eq!(
        session.history_key_grant_status(&caller, OPERATION),
        Err(IntentError::Rule(RuleError::Locked))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn new_work_checks_exact_scope_before_io_and_confirmed_material_cannot_be_replaced_after_restart() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let mut session = setup_work(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session, &alice, &bob, &fixture);
    let before = reads.get();
    let signer = CountDevice {
        key: &alice.device,
        calls: Cell::new(0),
        enabled: Cell::new(true),
    };
    for field in 0..4 {
        let mut changed = request.clone();
        match field {
            0 => changed.plan.recipients.base = fixture.policy,
            1 => changed.plan.recipients.recipients.clear(),
            2 => changed.plan.source.distribution = ObjectId::from_bytes([0x97; 32]),
            _ => changed.plan.recipients.identities.clear(),
        }
        assert!(
            session
                .prepare_history_key_grant(
                    &caller,
                    OPERATION,
                    changed,
                    &signer,
                    &mut FailAfter(0, Entropy(0xa0))
                )
                .is_err()
        );
    }
    assert!(
        session
            .prepare_history_key_grant_with_stored_keys(
                &bob.caller(session.kernel().unwrap()),
                OPERATION,
                request.clone(),
                &mut FailAfter(0, Entropy(0xa0))
            )
            .is_err()
    );
    assert_eq!(signer.calls.get(), 0);
    assert_eq!(reads.get(), before);
    let source_key = material_key(&fixture.source);
    let saved = repository.records.borrow_mut().remove(&source_key).unwrap();
    assert!(
        session
            .prepare_history_key_grant(
                &caller,
                OPERATION,
                request.clone(),
                &signer,
                &mut FailAfter(0, Entropy(0xa0))
            )
            .is_err()
    );
    assert_eq!(signer.calls.get(), 0);
    assert_eq!(
        session.history_key_grant_status(&caller, OPERATION),
        Err(IntentError::RecoveryRequired)
    );
    repository.records.borrow_mut().insert(source_key, saved);
    session.recover(&mut Entropy(0xb0)).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    assert_eq!(
        session.history_key_grant_status(&caller, OPERATION),
        Err(IntentError::UnknownOperation)
    );
    session
        .prepare_history_key_grant_with_stored_keys(&caller, OPERATION, request, &mut Entropy(0xa0))
        .unwrap();
    let records = repository.records.borrow().clone();
    for corrupt in [false, true] {
        *repository.records.borrow_mut() = records.clone();
        if corrupt {
            repository
                .records
                .borrow_mut()
                .get_mut(&source_key)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        } else {
            repository.records.borrow_mut().remove(&source_key);
        }
        assert!(
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xb1))
                .is_err()
        );
    }
}
