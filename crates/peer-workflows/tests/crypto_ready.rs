use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{DomainIndexStatus, IntentError, PhaseSecretStatus, ResourceSession};
use protocol_crypto::{
    DeviceSigningKey, DomainIndexKey, EntropySource, EntropyUnavailable, HpkeReceivingKey,
    ManagementSigningKey,
};
use protocol_types::codec::WireValue;
use protocol_types::local::LocalRecordPurpose;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::keys::{DomainIndexBinding, KeyDistribution, PhaseSecretBinding};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{ControlTransition, RuleError};

mod support;
use support::*;

#[derive(Default)]
struct Model {
    repository: TestRepository,
    reads: Rc<Cell<usize>>,
    fault: Rc<Cell<Option<Fault>>>,
}

impl Model {
    fn setup(&self, actors: &[&Actor]) -> (ResourceSession<ProbeRepository>, ManagementSigningKey) {
        setup_repository(
            ProbeRepository {
                inner: FaultRepository {
                    inner: self.repository.clone(),
                    fault: self.fault.clone(),
                },
                reads: self.reads.clone(),
            },
            actors,
            0xf0,
        )
    }
}

struct ProbeRepository {
    inner: FaultRepository,
    reads: Rc<Cell<usize>>,
}

impl Repository for ProbeRepository {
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

fn rotate(
    session: &mut ResourceSession<impl Repository>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    seed: u8,
) -> KeyDistribution {
    let kernel = session.kernel().unwrap();
    let caller = owner.caller(kernel);
    let prepared = kernel
        .prepare_key_distribution(
            &caller,
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap();
    let distribution = prepared.distribution().clone();
    drop(prepared);
    let request = domain_record(
        kernel,
        owner,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(distribution.clone()),
        },
        vec![],
        seed,
    )
    .request;
    let record = session
        .issue_domain_control(&caller, request, manager, &mut Entropy(0x80))
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            DomainControlId::from_object_id(record.object_id()),
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x84),
        )
        .unwrap();
    distribution
}

fn cache_phase(session: &mut ResourceSession<impl Repository>, actor: &Actor) -> PhaseSecretStatus {
    session
        .cache_current_phase_secret(
            &actor.caller(session.kernel().unwrap()),
            DOMAIN,
            &actor.receiving,
            &mut Entropy(0x85),
        )
        .unwrap()
}

fn cache_index(session: &mut ResourceSession<impl Repository>, actor: &Actor) -> DomainIndexStatus {
    session
        .cache_current_domain_index_key(
            &actor.caller(session.kernel().unwrap()),
            DOMAIN,
            &actor.receiving,
            &mut Entropy(0x86),
        )
        .unwrap()
}

fn phase_key(binding: &PhaseSecretBinding) -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::DomainPhaseSecret,
        &binding.to_canonical_bytes(),
    )
}

fn index_key(binding: &DomainIndexBinding) -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::DomainIndexKey,
        &binding.to_canonical_bytes(),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn readiness_reopens_from_both_original_effects_without_writes_or_persisted_capabilities() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let outsider = Actor::new(50);
    let model = Model::default();
    let (mut session, manager) = model.setup(&[&alice, &bob, &outsider]);
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let reads = model.reads.get();
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::Rule(RuleError::WaitingKeys))
    ));
    assert_eq!(model.reads.get(), reads);
    let expected = rotate(&mut session, &alice, &manager, 0x60);
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::UnknownPhaseSecret)
    ));
    let phase = cache_phase(&mut session, &alice);
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::UnknownDomainIndexKey)
    ));
    let index = cache_index(&mut session, &alice);
    let records = model.repository.records.borrow().clone();
    let reads = model.reads.get();
    let ready = session.open_crypto_ready(&caller, DOMAIN).unwrap();
    assert_eq!(model.reads.get(), reads + 2);
    let binding = session.crypto_ready_binding(&ready).unwrap().clone();
    assert_eq!(binding.phase, phase.binding);
    assert_eq!(binding.index, index.binding);
    assert_eq!(
        binding.policy,
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap()
    );
    let other = bob.caller(session.kernel().unwrap());
    let reader = session.open_crypto_ready(&other, DOMAIN).unwrap();
    assert_eq!(session.crypto_ready_binding(&reader).unwrap(), &binding);
    let reads = model.reads.get();
    for (position, recipient) in expected.plan.recipients.iter().enumerate() {
        let subject = replica_kernel::Subject {
            user: recipient.user,
            device: recipient.device,
        };
        for current in [&ready, &reader] {
            assert_eq!(
                session.key_envelope(current, subject).unwrap(),
                &expected.envelopes[position]
            );
            assert_eq!(
                session.index_key_envelope(current, subject).unwrap(),
                &expected.index_envelopes[position]
            );
        }
    }
    for domain in [DOMAIN, AccessDomainId::from_bytes([0xff; 32])] {
        assert!(matches!(
            session.open_crypto_ready(&outsider.caller(session.kernel().unwrap()), domain),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
    }
    assert_eq!(model.reads.get(), reads);
    let session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let reads = model.reads.get();
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert!(matches!(
        session.key_envelope(&ready, alice.subject),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert!(session.crypto_ready_binding(&ready).is_err());
    assert_eq!(model.reads.get(), reads);
    let fresh = alice.caller(session.kernel().unwrap());
    let reopened = session.open_crypto_ready(&fresh, DOMAIN).unwrap();
    assert_eq!(session.crypto_ready_binding(&reopened).unwrap(), &binding);
    assert_eq!(*model.repository.records.borrow(), records);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn each_final_material_seam_stays_unready_until_original_transaction_recovery() {
    let alice = Actor::new(10);
    for phase_last in [false, true] {
        for seam in 0..5 {
            let model = Model::default();
            let (mut session, manager) = model.setup(&[&alice]);
            rotate(&mut session, &alice, &manager, 0x60);
            let original_key = if phase_last {
                index_key(&cache_index(&mut session, &alice).binding)
            } else {
                phase_key(&cache_phase(&mut session, &alice).binding)
            };
            let original = model.repository.records.borrow()[&original_key].clone();
            if seam >= 3 {
                model.fault.set(Some(if seam == 3 {
                    Fault::BeforeCommit
                } else {
                    Fault::AfterCommit
                }));
            }
            let mut entropy = FailAfter(if seam < 3 { seam } else { usize::MAX }, Entropy(0x87));
            let caller = alice.caller(session.kernel().unwrap());
            let failed = if phase_last {
                session
                    .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut entropy)
                    .map(|_| ())
            } else {
                session
                    .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut entropy)
                    .map(|_| ())
            };
            assert!(failed.is_err());
            assert_eq!(session.kernel().is_ok(), seam == 0);
            assert!(session.open_crypto_ready(&caller, DOMAIN).is_err());
            session.recover(&mut Entropy(0x90)).unwrap();
            cache_phase(&mut session, &alice);
            cache_index(&mut session, &alice);
            let caller = alice.caller(session.kernel().unwrap());
            session.open_crypto_ready(&caller, DOMAIN).unwrap();
            assert_eq!(model.repository.records.borrow()[&original_key], original);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn valid_orphan_material_cannot_be_promoted_by_reads_or_idempotent_receipt() {
    let alice = Actor::new(10);
    for phase_orphan in [false, true] {
        let model = Model::default();
        let (mut session, manager) = model.setup(&[&alice]);
        rotate(&mut session, &alice, &manager, 0x60);
        if phase_orphan {
            cache_index(&mut session, &alice);
        } else {
            cache_phase(&mut session, &alice);
        }
        let confirmed = model.repository.records.borrow().clone();
        let key = if phase_orphan {
            phase_key(&cache_phase(&mut session, &alice).binding)
        } else {
            index_key(&cache_index(&mut session, &alice).binding)
        };
        let orphan = model.repository.records.borrow()[&key].clone();
        let repository = session.into_repository();
        *model.repository.records.borrow_mut() = confirmed;
        model.repository.records.borrow_mut().insert(key, orphan);
        let records = model.repository.records.borrow().clone();
        let mut session =
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert!(matches!(
            session.open_crypto_ready(&caller, DOMAIN),
            Err(IntentError::InvalidSessionState)
        ));
        for seed in [0xa0, 0xb0] {
            session.recover(&mut Entropy(seed)).unwrap();
            let caller = alice.caller(session.kernel().unwrap());
            let mut entropy = Entropy(0x88);
            let result = if phase_orphan {
                session
                    .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut entropy)
                    .map(|_| ())
            } else {
                session
                    .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut entropy)
                    .map(|_| ())
            };
            assert_eq!(result, Err(IntentError::InvalidSessionState));
            assert_eq!(entropy.0, 0x88);
            assert!(matches!(
                session.open_crypto_ready(&caller, DOMAIN),
                Err(IntentError::RecoveryRequired)
            ));
        }
        assert_eq!(*model.repository.records.borrow(), records);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn observed_material_loss_stops_held_outputs_until_explicit_recovery_and_requalification() {
    let alice = Actor::new(10);
    for phase in [false, true] {
        for corrupt in [false, true] {
            let model = Model::default();
            let (mut session, manager) = model.setup(&[&alice]);
            rotate(&mut session, &alice, &manager, 0x60);
            let phase_status = cache_phase(&mut session, &alice);
            let index_status = cache_index(&mut session, &alice);
            let caller = alice.caller(session.kernel().unwrap());
            let ready = session.open_crypto_ready(&caller, DOMAIN).unwrap();
            let key = if phase {
                phase_key(&phase_status.binding)
            } else {
                index_key(&index_status.binding)
            };
            let original = model.repository.records.borrow()[&key].clone();
            if corrupt {
                model
                    .repository
                    .records
                    .borrow_mut()
                    .get_mut(&key)
                    .unwrap()
                    .value
                    .ciphertext[0] ^= 1;
            } else {
                model.repository.records.borrow_mut().remove(&key);
            }
            assert!(session.open_crypto_ready(&caller, DOMAIN).is_err());
            model.repository.records.borrow_mut().insert(key, original);
            let reads = model.reads.get();
            assert!(matches!(
                session.key_envelope(&ready, alice.subject),
                Err(IntentError::RecoveryRequired)
            ));
            assert!(matches!(
                session.index_key_envelope(&ready, alice.subject),
                Err(IntentError::RecoveryRequired)
            ));
            assert!(matches!(
                session.crypto_ready_binding(&ready),
                Err(IntentError::RecoveryRequired)
            ));
            assert_eq!(model.reads.get(), reads);
            session.recover(&mut Entropy(0x90)).unwrap();
            assert!(matches!(
                session.key_envelope(&ready, alice.subject),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
            let caller = alice.caller(session.kernel().unwrap());
            session.open_crypto_ready(&caller, DOMAIN).unwrap();
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn new_phase_and_pending_removal_stop_readiness_without_regenerating_or_deleting_material() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let model = Model::default();
    let (mut session, manager) = model.setup(&[&alice, &bob]);
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    rotate(&mut session, &alice, &manager, 0x60);
    let phase = cache_phase(&mut session, &alice);
    let index = cache_index(&mut session, &alice);
    let original_keys = [phase_key(&phase.binding), index_key(&index.binding)];
    let originals = original_keys.map(|key| model.repository.records.borrow()[&key].clone());
    let caller = bob.caller(session.kernel().unwrap());
    let old = session.open_crypto_ready(&caller, DOMAIN).unwrap();
    rotate(&mut session, &alice, &manager, 0x70);
    let reads = model.reads.get();
    assert!(matches!(
        session.key_envelope(&old, bob.subject),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(model.reads.get(), reads);
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::UnknownPhaseSecret)
    ));
    cache_phase(&mut session, &alice);
    let current = session.open_crypto_ready(&caller, DOMAIN).unwrap();
    let binding = session.crypto_ready_binding(&current).unwrap();
    assert_ne!(binding.phase, phase.binding);
    assert_eq!(binding.index, index.binding);
    let missing = FactId::from_object_id(ObjectId::from_bytes([0x91; 32]));
    let record = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![missing],
        2,
    );
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x88),
        )
        .unwrap();
    let owner = alice.caller(session.kernel().unwrap());
    let reads = model.reads.get();
    assert!(session.index_key_envelope(&current, bob.subject).is_err());
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert!(matches!(
        session.open_crypto_ready(&owner, DOMAIN),
        Err(IntentError::Rule(RuleError::WaitingSeal))
    ));
    assert_eq!(model.reads.get(), reads);
    for (key, original) in original_keys.into_iter().zip(originals) {
        assert_eq!(model.repository.records.borrow()[&key], original);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lock_recovery_scoped_identity_and_uncertain_transactions_recheck_before_material_io() {
    let alice = Actor::new(10);
    let outsider = Actor::new(30);
    for mode in 0..5 {
        let model = Model::default();
        let (mut session, manager) = model.setup(&[&alice, &outsider]);
        rotate(&mut session, &alice, &manager, 0x60);
        cache_phase(&mut session, &alice);
        cache_index(&mut session, &alice);
        let caller = alice.caller(session.kernel().unwrap());
        let ready = session.open_crypto_ready(&caller, DOMAIN).unwrap();
        match mode {
            0 => session.lock().unwrap(),
            1 => session.recover(&mut Entropy(0x90)).unwrap(),
            _ => {
                let actor = if mode == 2 { &alice } else { &outsider };
                let device = DeviceSigningKey::generate(&mut Entropy(0x92)).unwrap();
                let receiving = HpkeReceivingKey::generate(&mut Entropy(0x93)).unwrap();
                let record = user_record(
                    actor,
                    actor.genesis.id(),
                    DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                actor.subject.user,
                                EndpointId::from_bytes([0x94; 32]),
                                receiving.public_key(),
                                &device,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                    2,
                );
                if mode == 4 {
                    model.fault.set(Some(Fault::BeforeCommit));
                }
                let result = session.apply_control(
                    ControlTransition::ObserveUser(Box::new(record)),
                    &mut Entropy(0x95),
                );
                if mode == 4 {
                    assert!(result.is_err());
                } else {
                    result.unwrap();
                }
            }
        }
        let reads = model.reads.get();
        let result = session.key_envelope(&ready, alice.subject);
        if mode == 3 {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(IntentError::RecoveryRequired
                    | IntentError::Rule(RuleError::Locked | RuleError::StaleGeneration))
            ));
        }
        assert_eq!(model.reads.get(), reads);
        if mode == 4 {
            session.recover(&mut Entropy(0x96)).unwrap();
        }
        let caller = if mode == 0 {
            session.unlock(alice.subject, &alice.device).unwrap()
        } else {
            alice.caller(session.kernel().unwrap())
        };
        let reads = model.reads.get();
        let result = session.open_crypto_ready(&caller, DOMAIN);
        if mode == 2 {
            assert!(matches!(
                result,
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
            assert_eq!(model.reads.get(), reads);
        } else {
            result.unwrap();
            assert_eq!(model.reads.get(), reads + 2);
        }
    }
}
