use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{DomainRotationIntent, IntentError, ResourceSession};
use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, DeviceSigningPurpose, DomainIndexKey,
    EntropySource, EntropyUnavailable, HpkeReceivingKey, ManagementSigner, ManagementSigningKey,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{Appointment, ControlStatus, ControlTransition, RuleError};

use crate::support;
use support::*;

#[cfg(target_os = "linux")]
#[path = "domain_rotation/durable.rs"]
mod durable;

const OPERATION: OperationId = OperationId::from_bytes([0x51; 32]);

struct FailAfter(usize, Entropy);

impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.0 == 0 {
            return Err(EntropyUnavailable);
        }
        self.0 -= 1;
        self.1.fill_256_bits(output)
    }
}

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

struct CountRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
}

impl Repository for CountRepository {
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

fn setup_rotation<R: Repository>(repository: R, actors: &[&Actor]) -> ResourceSession<R> {
    let mut session =
        ResourceSession::create(repository, STORE, store_key(), &mut Entropy(0xf0)).unwrap();
    for actor in actors {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0xf1),
            )
            .unwrap();
    }
    let owner = actors[0];
    let caller = owner.caller(session.kernel().unwrap());
    let index = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let reference = owner.reference(session.kernel().unwrap());
    let genesis = DomainGenesis::sign(
        DOMAIN,
        reference,
        Appointment::new(0, owner.subject, &manager()).unwrap(),
        reference,
        index.commitment(),
        IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    session
        .create_domain_with_index(&caller, &genesis, &index, &mut Entropy(0xf2))
        .unwrap();
    session
        .cache_local_private_key(&caller, &owner.device, &mut Entropy(0xf3))
        .unwrap();
    session
        .cache_local_private_key(&caller, &owner.receiving, &mut Entropy(0xf4))
        .unwrap();
    session
        .cache_local_private_key(&caller, &manager(), &mut Entropy(0xf5))
        .unwrap();
    session
}

fn manager() -> ManagementSigningKey {
    ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap()
}

fn intent(session: &ResourceSession<impl Repository>) -> DomainRotationIntent {
    DomainRotationIntent {
        domain: DOMAIN,
        base: session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap(),
        profile: PROFILE,
        nonce: IntentNonce::from_bytes([0x52; 32]),
        seal: protocol_types::seal::HistorySealIndex::empty(DOMAIN),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_retry_uses_original_preparation_without_signing_entropy_or_private_key_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let mut session = setup_rotation(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &[&alice, &bob],
    );
    set_member(
        &mut session,
        &alice,
        &manager(),
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session);
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let signer = CountDevice {
        key: &alice.device,
        calls: Cell::new(0),
        enabled: Cell::new(true),
    };
    let status = session
        .prepare_domain_rotation(
            &caller,
            OPERATION,
            request.clone(),
            &signer,
            &mut Entropy(0x70),
        )
        .unwrap();
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::Rule(RuleError::WaitingKeys))
    ));
    let records = repository.records.borrow().clone();
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    assert_eq!(
        session.domain_rotation_status(&caller, OPERATION),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    let caller = alice.caller(session.kernel().unwrap());
    let before = reads.get();
    signer.enabled.set(false);
    assert_eq!(
        session.prepare_domain_rotation(
            &caller,
            OPERATION,
            request.clone(),
            &signer,
            &mut FailAfter(0, Entropy(0x71))
        ),
        Ok(status)
    );
    assert_eq!(
        session.prepare_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            request,
            &mut FailAfter(0, Entropy(0x71))
        ),
        Ok(status)
    );
    assert_eq!(
        session.domain_rotation_status(&caller, OPERATION),
        Ok(status)
    );
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(reads.get(), before);
    assert_eq!(*repository.records.borrow(), records);
    let viewer = bob.caller(session.kernel().unwrap());
    assert_eq!(
        session.domain_rotation_status(&viewer, OPERATION),
        Err(IntentError::UnknownOperation)
    );

    let management = manager();
    let signer = CountManager(&management, Cell::new(0));
    let record = session
        .issue_prepared_domain_rotation(&caller, OPERATION, &signer, &mut Entropy(0x72))
        .unwrap();
    assert_eq!(
        status.candidate,
        ObjectId::for_stored_object(&record.request.to_canonical_bytes())
    );
    assert_eq!(signer.1.get(), 1);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .status(),
        ControlStatus::WaitingSeal
    );
    let ready = session
        .advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0x73))
        .unwrap();
    let binding = session.crypto_ready_binding(&ready).unwrap().clone();
    assert_eq!(
        binding.policy,
        DomainControlId::from_object_id(record.object_id())
    );
    assert_eq!(binding.phase.context.phase, status.phase);
    session.key_envelope(&ready, bob.subject).unwrap();
    let records = repository.records.borrow().clone();
    session
        .advance_domain_rotation_with_stored_keys(
            &caller,
            OPERATION,
            &mut FailAfter(0, Entropy(0x74)),
        )
        .unwrap();
    assert_eq!(*repository.records.borrow(), records);
    let session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x91),
    )
    .unwrap();
    assert!(matches!(
        session.crypto_ready_binding(&ready),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let caller = alice.caller(session.kernel().unwrap());
    let ready = session.open_crypto_ready(&caller, DOMAIN).unwrap();
    assert_eq!(session.crypto_ready_binding(&ready).unwrap(), &binding);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn preparation_faults_keep_one_fixed_candidate_or_no_published_work() {
    let alice = Actor::new(10);
    let mut baseline = setup_rotation(TestRepository::default(), &[&alice]);
    let caller = alice.caller(baseline.kernel().unwrap());
    let request = intent(&baseline);
    let expected = baseline
        .prepare_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            request.clone(),
            &mut Entropy(0x70),
        )
        .unwrap();
    // One phase secret, two HPKE encapsulations, then entry/frontier encryption.
    for mode in 0..7 {
        let fault = Rc::new(Cell::new(None));
        let repository = TestRepository::default();
        let mut session = setup_rotation(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice],
        );
        let before = repository.records.borrow().clone();
        let caller = alice.caller(session.kernel().unwrap());
        let signer = CountDevice {
            key: &alice.device,
            calls: Cell::new(0),
            enabled: Cell::new(true),
        };
        let failed = if mode < 5 {
            session.prepare_domain_rotation(
                &caller,
                OPERATION,
                request.clone(),
                &signer,
                &mut FailAfter(mode, Entropy(0x70)),
            )
        } else {
            fault.set(Some(if mode == 5 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            session.prepare_domain_rotation(
                &caller,
                OPERATION,
                request.clone(),
                &signer,
                &mut Entropy(0x70),
            )
        };
        assert!(failed.is_err(), "failure boundary {mode}");
        if mode < 3 {
            assert_eq!(signer.calls.get(), 0);
            assert_eq!(
                session.domain_rotation_status(&caller, OPERATION),
                Err(IntentError::UnknownOperation)
            );
            assert_eq!(*repository.records.borrow(), before);
        } else {
            assert_eq!(signer.calls.get(), 1);
            assert!(matches!(
                session.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            signer.enabled.set(false);
            session.recover(&mut Entropy(0x90)).unwrap();
        }
        let caller = alice.caller(session.kernel().unwrap());
        let actual = session
            .prepare_domain_rotation(
                &caller,
                OPERATION,
                request.clone(),
                &signer,
                &mut Entropy(0x70),
            )
            .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(signer.calls.get(), 1);
        session
            .advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0x80))
            .unwrap();
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn advancement_recovers_every_entropy_and_transaction_boundary_without_rotating_again() {
    let alice = Actor::new(10);
    // Issuance: 3 encryptions; seal completion: 2; phase receipt: 3.
    for mode in 0..14 {
        let remaining = Rc::new(Cell::new(None));
        let mut session = setup_rotation(
            FaultAtRepository {
                inner: TestRepository::default(),
                remaining: remaining.clone(),
            },
            &[&alice],
        );
        let caller = alice.caller(session.kernel().unwrap());
        let request = intent(&session);
        let status = session
            .prepare_domain_rotation_with_stored_key(
                &caller,
                OPERATION,
                request,
                &mut Entropy(0x70),
            )
            .unwrap();
        let failed = if mode < 8 {
            session.advance_domain_rotation_with_stored_keys(
                &caller,
                OPERATION,
                &mut FailAfter(mode, Entropy(0x80)),
            )
        } else {
            remaining.set(Some((((mode - 8) / 2 + 1) as u64, mode % 2 == 1)));
            session.advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0x80))
        };
        assert!(failed.is_err(), "failure boundary {mode}");
        let readiness = session.open_crypto_ready(&caller, DOMAIN).err();
        assert_eq!(
            readiness,
            Some(if mode == 5 {
                IntentError::UnknownPhaseSecret
            } else {
                IntentError::RecoveryRequired
            }),
            "failure boundary {mode}",
        );
        session.recover(&mut Entropy(0x90)).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(
            session.domain_rotation_status(&caller, OPERATION),
            Ok(status)
        );
        let ready = session
            .advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0xa0))
            .unwrap();
        let record = session
            .issue_prepared_domain_rotation_with_stored_key(
                &caller,
                OPERATION,
                &mut FailAfter(0, Entropy(0xa1)),
            )
            .unwrap();
        assert_eq!(
            status.candidate,
            ObjectId::for_stored_object(&record.request.to_canonical_bytes())
        );
        assert_eq!(
            session
                .crypto_ready_binding(&ready)
                .unwrap()
                .phase
                .context
                .phase,
            1
        );
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_phase()
                .unwrap(),
            1
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn approval_drift_nonmanagers_lock_and_stale_predecessors_fail_before_io_or_entropy() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let mut session = setup_rotation(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &[&alice, &bob],
    );
    set_member(
        &mut session,
        &alice,
        &manager(),
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session);
    session
        .prepare_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            request.clone(),
            &mut Entropy(0x70),
        )
        .unwrap();
    let before = reads.get();
    let records = repository.records.borrow().clone();
    for field in 0..5 {
        let mut changed = request.clone();
        match field {
            0 => changed.domain = AccessDomainId::from_bytes([0x61; 32]),
            1 => changed.base = DomainControlId::from_object_id(ObjectId::from_bytes([0x61; 32])),
            2 => changed.profile = ProtocolProfileId::from_bytes([0x61; 32]),
            3 => changed.nonce = IntentNonce::from_bytes([0x61; 32]),
            _ => {
                changed.seal = seal_index(
                    session.kernel().unwrap(),
                    vec![FactId::from_object_id(ObjectId::from_bytes([0x61; 32]))],
                )
            }
        }
        assert_eq!(
            session.prepare_domain_rotation_with_stored_key(
                &caller,
                OPERATION,
                changed,
                &mut FailAfter(0, Entropy(0x71))
            ),
            Err(IntentError::OperationConflict)
        );
    }
    let viewer = bob.caller(session.kernel().unwrap());
    assert_eq!(
        session.prepare_domain_rotation_with_stored_key(
            &viewer,
            OPERATION,
            request.clone(),
            &mut FailAfter(0, Entropy(0x71))
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    let mut stale = request.clone();
    stale.base = DomainControlId::from_object_id(ObjectId::from_bytes([0x62; 32]));
    assert_eq!(
        session.prepare_domain_rotation_with_stored_key(
            &caller,
            OperationId::from_bytes([0x62; 32]),
            stale,
            &mut FailAfter(0, Entropy(0x71))
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    session.lock().unwrap();
    assert_eq!(
        session.prepare_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            request,
            &mut FailAfter(0, Entropy(0x71))
        ),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(reads.get(), before);
    assert_eq!(*repository.records.borrow(), records);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identity_changes_cannot_resign_a_prepared_plan_or_silently_replace_it() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let charlie = Actor::new(50);
    for retirement in [false, true] {
        let mut session = setup_rotation(TestRepository::default(), &[&alice, &bob, &charlie]);
        set_member(
            &mut session,
            &alice,
            &manager(),
            bob.subject.user,
            Some(Role::Viewer),
            vec![],
            1,
        );
        let key = DeviceSigningKey::generate(&mut Entropy(0x60)).unwrap();
        let registration = DeviceRegistration::sign(
            bob.subject.user,
            EndpointId::from_bytes([0x60; 32]),
            HpkeReceivingKey::generate(&mut Entropy(0x61))
                .unwrap()
                .public_key(),
            &key,
        )
        .unwrap();
        if retirement {
            let record = user_record(
                &bob,
                bob.genesis.id(),
                DeviceChanges {
                    enroll: vec![registration.clone()],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
                2,
            );
            session
                .apply_control(
                    ControlTransition::ObserveUser(Box::new(record)),
                    &mut Entropy(0x62),
                )
                .unwrap();
        }
        let caller = alice.caller(session.kernel().unwrap());
        let request = intent(&session);
        let status = session
            .prepare_domain_rotation_with_stored_key(
                &caller,
                OPERATION,
                request.clone(),
                &mut Entropy(0x70),
            )
            .unwrap();
        let changes = if retirement {
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![registration.subject.device]),
                next_manager: None,
            }
        } else {
            DeviceChanges {
                enroll: vec![registration],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            }
        };
        let record = user_record(
            &bob,
            bob.reference(session.kernel().unwrap()).control,
            changes,
            3,
        );
        session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record)),
                &mut Entropy(0x63),
            )
            .unwrap();
        let mut session = ResourceSession::open(
            session.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(
            session.prepare_domain_rotation_with_stored_key(
                &caller,
                OPERATION,
                request.clone(),
                &mut FailAfter(0, Entropy(0x71))
            ),
            Ok(status)
        );
        let management = manager();
        let signer = CountManager(&management, Cell::new(0));
        assert_eq!(
            session.issue_prepared_domain_rotation(
                &caller,
                OPERATION,
                &signer,
                &mut FailAfter(0, Entropy(0x71))
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(signer.1.get(), 0);
        let fresh = OperationId::from_bytes([0x64; 32]);
        session
            .prepare_domain_rotation_with_stored_key(&caller, fresh, request, &mut Entropy(0x72))
            .unwrap();
        session
            .advance_domain_rotation_with_stored_keys(&caller, fresh, &mut Entropy(0x80))
            .unwrap();
        assert!(matches!(
            session.advance_domain_rotation_with_stored_keys(
                &caller,
                OPERATION,
                &mut FailAfter(0, Entropy(0x81))
            ),
            Err(IntentError::ManagementConflict)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_seal_resumes_original_issuance_and_later_policies_are_not_this_intents_completion() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let mut session = setup_rotation(repository.clone(), &[&alice]);
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session);
    session
        .prepare_domain_rotation_with_stored_key(&caller, OPERATION, request, &mut Entropy(0x70))
        .unwrap();
    let old = session
        .advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0x80))
        .unwrap();
    let fact = file(session.kernel().unwrap(), &alice, vec![], 0x41);
    let next = OperationId::from_bytes([0x65; 32]);
    let mut request = intent(&session);
    request.seal = seal_index(session.kernel().unwrap(), vec![fact.id()]);
    let status = session
        .prepare_domain_rotation_with_stored_key(&caller, next, request, &mut Entropy(0x71))
        .unwrap();
    assert!(
        matches!(session.advance_domain_rotation_with_stored_keys(&caller, next, &mut Entropy(0x81)), Err(IntentError::Rule(RuleError::MissingFact(id))) if id == fact.id())
    );
    assert!(matches!(
        session.crypto_ready_binding(&old),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::Rule(RuleError::WaitingSeal))
    ));
    session
        .retain_history_candidate(fact.original(), &mut Entropy(0x82))
        .unwrap();
    let ready = session
        .advance_domain_rotation_with_stored_keys(&caller, next, &mut Entropy(0x83))
        .unwrap();
    assert_eq!(
        session
            .crypto_ready_binding(&ready)
            .unwrap()
            .phase
            .context
            .phase,
        status.phase
    );
    let records = repository.records.borrow().clone();
    assert!(matches!(
        session.advance_domain_rotation_with_stored_keys(
            &caller,
            OPERATION,
            &mut FailAfter(0, Entropy(0x84))
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(*repository.records.borrow(), records);
    session.crypto_ready_binding(&ready).unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn replay_preparation_checks_original_evidence_but_cannot_create_a_control_or_capability() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let mut session = setup_rotation(TestRepository::default(), &[&alice, &bob]);
    let caller = alice.caller(session.kernel().unwrap());
    let request = intent(&session);
    session
        .prepare_domain_rotation_with_stored_key(&caller, OPERATION, request, &mut Entropy(0x70))
        .unwrap();
    let record = session
        .issue_prepared_domain_rotation_with_stored_key(&caller, OPERATION, &mut Entropy(0x80))
        .unwrap();
    let original = setup_rotation(TestRepository::default(), &[&alice, &bob]);
    let kernel = original.kernel().unwrap();
    let checkpoint = kernel.control_checkpoint();
    kernel
        .check_domain_control_preparation(alice.subject, &record.request)
        .unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert!(
        !kernel
            .authority(DOMAIN)
            .unwrap()
            .has_control(DomainControlId::from_object_id(record.object_id()))
    );
    assert!(matches!(
        kernel.open_key_publication(&alice.caller(kernel), DOMAIN),
        Err(RuleError::WaitingKeys)
    ));
    assert_eq!(
        kernel.check_domain_control_preparation(bob.subject, &record.request),
        Err(RuleError::NotAuthorized)
    );
    for field in 0..5 {
        let mut changed = record.request.clone();
        match field {
            0 => changed.signature = Ed25519Signature::from_bytes([0; 64]),
            1 => changed.body.term += 1,
            2 => {
                changed.body.predecessor =
                    DomainControlId::from_object_id(ObjectId::from_bytes([0x66; 32]))
            }
            3 => {
                let DomainChange::RotateSecret { distribution } = &mut changed.body.action.change
                else {
                    unreachable!()
                };
                if let replica_kernel::keys::KeyDistributionPayload::Inline(shard) =
                    &mut distribution.payload
                {
                    shard.index_envelopes.clear();
                }
            }
            _ => changed.body.scope = ControlScope::User(alice.subject.user),
        }
        assert!(
            kernel
                .check_domain_control_preparation(alice.subject, &changed)
                .is_err()
        );
        assert_eq!(kernel.control_checkpoint(), checkpoint);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn enrolling_second_device_uses_o1_grant_phase_access_and_retiring_triggers_full_rotate() {
    let alice = Actor::new(0x11);
    let mut session = setup_rotation(TestRepository::default(), &[&alice]);
    let caller = alice.caller(session.kernel().unwrap());
    // setup_rotation already cached alice.device, alice.receiving, domain manager, and DomainIndexKey.
    session
        .cache_local_private_key(&caller, &alice.manager, &mut Entropy(0x23))
        .unwrap();
    let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);

    // Establish phase 1 via RotateSecret and cache PhaseSecret + DomainIndexKey.
    let base = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let seal = session
        .kernel()
        .unwrap()
        .current_seal_index(&caller, DOMAIN)
        .unwrap();
    session
        .prepare_domain_rotation_with_stored_key(
            &caller,
            OPERATION,
            DomainRotationIntent {
                domain: DOMAIN,
                base,
                profile: PROFILE,
                nonce: IntentNonce::from_bytes([0x25; 32]),
                seal,
            },
            &mut Entropy(0x26),
        )
        .unwrap();
    session
        .advance_domain_rotation_with_stored_keys(&caller, OPERATION, &mut Entropy(0x27))
        .unwrap();
    session
        .cache_current_phase_secret_with_stored_key(&caller, DOMAIN, &mut Entropy(0x28))
        .unwrap();
    let phase1 = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_phase()
        .unwrap();
    let phase1_handle = session
        .kernel()
        .unwrap()
        .open_phase_secret_handle(&caller, DOMAIN)
        .unwrap();
    let phase1_secret = session.load_phase_secret(&caller, &phase1_handle).unwrap();

    // Enroll a second device on Alice via execute_or_enqueue_user_changes ->
    // refresh_user_domains_on_local_host -> refresh_domain_for_member.
    let dev2 = DeviceSigningKey::generate(&mut Entropy(0x31)).unwrap();
    let dev2_recv = HpkeReceivingKey::generate(&mut Entropy(0x32)).unwrap();
    let dev2_reg = DeviceRegistration::sign(
        alice.subject.user,
        EndpointId::from_bytes([0x33; 32]),
        dev2_recv.public_key(),
        &dev2,
    )
    .unwrap();
    let dev2_subject = replica_kernel::Subject {
        user: alice.subject.user,
        device: dev2.device_id(),
    };
    session
        .execute_or_enqueue_user_changes(
            &caller,
            OperationId::from_bytes([0x34; 32]),
            PROFILE,
            DeviceChanges {
                enroll: vec![dev2_reg],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            IntentNonce::from_bytes([0x35; 32]),
            &mut Entropy(0x36),
        )
        .unwrap();

    // O(1) GrantPhaseAccess must NOT bump the domain phase number!
    let phase_after_enroll = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_phase()
        .unwrap();
    assert_eq!(phase_after_enroll, phase1);

    // Newly enrolled device decrypts BOTH PhaseSecret and DomainIndexKey in O(1).
    let dev2_caller = session
        .kernel()
        .unwrap()
        .authenticate(dev2_subject, &dev2)
        .unwrap();
    let decrypted_phase = session
        .kernel()
        .unwrap()
        .open_current_phase_secret(&dev2_caller, DOMAIN, &dev2_recv)
        .unwrap();
    assert_eq!(
        decrypted_phase.expose_secret(),
        phase1_secret.expose_secret()
    );
    let dev2_index_handle = session
        .kernel()
        .unwrap()
        .open_domain_index_handle(&dev2_caller, DOMAIN)
        .unwrap();
    let decrypted_index = session
        .kernel()
        .unwrap()
        .decrypt_domain_index_key(&dev2_index_handle, &dev2_recv)
        .unwrap();
    assert_eq!(decrypted_index.expose_secret(), index_key.expose_secret());

    // Now retire dev2 -> refresh_domain_for_member MUST detect StaleGeneration
    // and fall through to a full RotateSecret (incrementing phase and excluding dev2)!
    session
        .execute_or_enqueue_user_changes(
            &caller,
            OperationId::from_bytes([0x41; 32]),
            PROFILE,
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![dev2.device_id()]),
                next_manager: None,
            },
            IntentNonce::from_bytes([0x42; 32]),
            &mut Entropy(0x43),
        )
        .unwrap();

    let phase_after_retire = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_phase()
        .unwrap();
    assert_eq!(phase_after_retire, phase1 + 1);

    // Retired dev2 cannot authenticate or decrypt; Alice dev1 is CryptoReady on phase1 + 1.
    assert!(
        session
            .kernel()
            .unwrap()
            .authenticate(dev2_subject, &dev2)
            .is_err()
    );
    let ready = session.open_crypto_ready(&caller, DOMAIN).unwrap();
    assert!(matches!(
        session.key_envelope(&ready, dev2_subject),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    let phase2_handle = session
        .kernel()
        .unwrap()
        .open_phase_secret_handle(&caller, DOMAIN)
        .unwrap();
    let phase2_secret = session.load_phase_secret(&caller, &phase2_handle).unwrap();
    assert_ne!(phase2_secret.expose_secret(), phase1_secret.expose_secret());
}
