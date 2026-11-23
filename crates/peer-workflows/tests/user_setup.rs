use std::cell::Cell;
use std::rc::Rc;

use identity_root::{RecoveryCard, RecoveryCardBytes};
use peer_workflows::{
    HostError, HostLockState, IntentError, KeyHostError, KeyHostInteraction, LocalUserKeys,
    PrivateKeyBinding, ProtectedStoreKey, RecoveryMaterial, RecoveryMaterialAction,
    RecoveryMaterialError, RecoveryMaterialHost, RecoveryMaterialReceipt, RecoverySetupRequest,
    ResourceHost, ResourceSession, UserSetupIdentity,
};
use protocol_crypto::{
    EntropySource, EntropyUnavailable, RecoveryMaterialBinding, RecoveryMaterialCheck,
};
use protocol_types::codec::WireValue;
use protocol_types::local::{LocalPrivateKeyId, LocalRecordPurpose};
use protocol_types::{LocalRecordId, LocalStoreId, OperationId, RecoveryTargetId};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{ControlTransition, RuleError};

use crate::support;
use support::*;

#[cfg(target_os = "linux")]
#[path = "user_setup/durable.rs"]
mod durable;

#[path = "user_setup/creation.rs"]
mod creation;

const USER: KeyHostInteraction = KeyHostInteraction::UserInitiated;
const TARGET: RecoveryTargetId = RecoveryTargetId::from_bytes([0x81; 32]);

fn setup_request() -> RecoverySetupRequest {
    RecoverySetupRequest {
        target: TARGET,
        operation: OperationId::from_bytes([0x82; 32]),
        profile: IDENTITY_PROFILE,
    }
}

struct NeverEntropy;
impl EntropySource for NeverEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("unexpected entropy or replacement root")
    }
}

struct FailAfter(usize);
impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, bytes: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.0 == 0 {
            return Err(EntropyUnavailable);
        }
        self.0 -= 1;
        bytes.fill(0xe0);
        Ok(())
    }
}

/// Deterministic artifact model, not a physical persistence or approval test.
#[derive(Default)]
struct CardHost {
    bytes: Option<RecoveryCardBytes>,
    provisions: usize,
    reads: usize,
}

impl CardHost {
    fn import(&self) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        let bytes = self
            .bytes
            .as_ref()
            .ok_or(RecoveryMaterialError::UnknownMaterial)?;
        let card = RecoveryCard::import(bytes.as_bytes())
            .map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
        Ok(RecoveryMaterial::from_persisted_card(TARGET, card))
    }
}

impl RecoveryMaterialHost for CardHost {
    fn target(&self) -> RecoveryTargetId {
        TARGET
    }

    fn provision(
        &mut self,
        request: RecoverySetupRequest,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        assert_eq!(interaction, USER);
        assert_eq!(request, setup_request());
        self.provisions += 1;
        if self.bytes.is_none() {
            let card = RecoveryCard::generate(request.operation, request.profile, entropy).unwrap();
            self.bytes = Some(card.expose_bytes());
        }
        self.import()
    }

    fn read(
        &mut self,
        receipt: RecoveryMaterialReceipt,
        interaction: KeyHostInteraction,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        assert_eq!(interaction, USER);
        self.reads += 1;
        let material = self.import()?;
        if material.receipt() != receipt {
            return Err(RecoveryMaterialError::InvalidMaterial);
        }
        Ok(material)
    }
}

#[derive(Default)]
struct Harness {
    repository: TestRepository,
    fault: Rc<Cell<Option<Fault>>>,
    calls: Rc<Cell<u64>>,
}

impl Harness {
    fn repository(&self) -> ProbeRepository {
        ProbeRepository {
            inner: FaultRepository {
                inner: self.repository.clone(),
                fault: self.fault.clone(),
            },
            calls: self.calls.clone(),
        }
    }

    fn create(&self) -> ResourceSession<ProbeRepository> {
        ResourceSession::create(self.repository(), STORE, store_key(), &mut Entropy(0xf0)).unwrap()
    }
}

struct ProbeRepository {
    inner: FaultRepository,
    calls: Rc<Cell<u64>>,
}

impl Repository for ProbeRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.recover()
    }
    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.read(key)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.commit(transaction)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn setup_records_approval_before_root_io_and_cold_resume_only_reads_the_exact_original_artifact() {
    let h = Harness::default();
    let mut session = h.create();
    let initial = session
        .begin_user_setup(setup_request(), &mut Entropy(0x90))
        .unwrap();
    assert_eq!(initial.material, None);
    let calls = h.calls.get();
    assert_eq!(
        session.begin_user_setup(setup_request(), &mut NeverEntropy),
        Ok(initial)
    );
    assert_eq!(
        session.begin_user_setup(
            RecoverySetupRequest {
                operation: OperationId::from_bytes([0; 32]),
                ..setup_request()
            },
            &mut NeverEntropy
        ),
        Err(IntentError::UserSetupConflict)
    );
    assert_eq!(h.calls.get(), calls);
    let mut cards = CardHost::default();
    let request = session.begin_recovery_material_request().unwrap();
    assert_eq!(request.store_id(), STORE);
    assert_eq!(request.setup(), setup_request());
    assert_eq!(request.action(), RecoveryMaterialAction::Provision);
    let result = request.resolve(&mut cards, USER, &mut Entropy(10));
    let material = session
        .complete_recovery_material_request(request, result, &mut Entropy(0x91))
        .unwrap();
    let receipt = material.receipt();
    assert_eq!(
        session.user_setup_status().unwrap().unwrap().material,
        Some(receipt)
    );
    drop((session, material));
    let snapshot = h.repository.records.borrow().clone();

    let mut host = ResourceHost::new(h.repository(), STORE);
    let attempt = host.begin_user_setup_unlock().unwrap();
    assert_eq!(attempt.store_id(), STORE);
    let status = host
        .complete_protected_user_setup_unlock(
            attempt,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut Entropy(0xa0),
        )
        .unwrap();
    assert_eq!(status.material, Some(receipt));
    assert_eq!(*h.repository.records.borrow(), snapshot);
    let session = host.session_mut().unwrap();
    let request = session.begin_recovery_material_request().unwrap();
    assert_eq!(request.action(), RecoveryMaterialAction::Read);
    let calls = h.calls.get();
    let result = request.resolve(&mut cards, USER, &mut NeverEntropy);
    let material = session
        .complete_recovery_material_request(request, result, &mut NeverEntropy)
        .unwrap();
    assert_eq!(material.receipt(), receipt);
    assert_eq!(cards.provisions, 1);
    assert_eq!(cards.reads, 1);
    assert_eq!(h.calls.get(), calls);

    let alice = Actor::new(10);
    let check = RecoveryMaterialCheck::new(receipt.material, &mut Entropy(0xa1)).unwrap();
    let proof = material
        .card()
        .phrase()
        .verify_recovery_material(&check)
        .unwrap();
    let late = session.begin_recovery_material_request().unwrap();
    session
        .initialize_user_with_keys(
            &alice.genesis,
            alice.subject.user,
            IDENTITY_PROFILE,
            LocalUserKeys {
                signing: &alice.device,
                receiving: &alice.receiving,
                management: &alice.manager,
            },
            &proof,
            &mut Entropy(0xa2),
        )
        .unwrap();
    let calls = h.calls.get();
    assert!(matches!(
        session.complete_recovery_material_request(late, Ok(material), &mut NeverEntropy),
        Err(IntentError::StaleRecoveryRequest)
    ));
    assert_eq!(h.calls.get(), calls);
    let identity = UserSetupIdentity {
        subject: alice.subject,
        genesis: alice.genesis.id(),
    };
    assert_eq!(
        session.user_setup_status().unwrap().unwrap().identity,
        Some(identity)
    );
    assert_eq!(host.lock(), Ok(HostLockState::Locked));
    let attempt = host.begin_user_setup_unlock().unwrap();
    let status = host
        .complete_protected_user_setup_unlock(
            attempt,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut Entropy(0xb0),
        )
        .unwrap();
    assert_eq!(status.identity, Some(identity));
    host.with_local_device(|session, caller, _| {
        assert_eq!(session.kernel()?.caller_subject(caller)?, identity.subject);
        Ok(())
    })
    .unwrap();
    host.lock().unwrap();
    let attempt = host.begin_unlock(alice.subject).unwrap();
    host.complete_protected_local_unlock(
        attempt,
        ProtectedStoreKey::system_software(STORE, store_key()),
        &mut Entropy(0xb1),
    )
    .unwrap();
}

fn setup_material<R: Repository>(session: &mut ResourceSession<R>) -> RecoveryMaterial {
    session
        .begin_user_setup(setup_request(), &mut Entropy(0x90))
        .unwrap();
    let mut cards = CardHost::default();
    let request = session.begin_recovery_material_request().unwrap();
    let result = request.resolve(&mut cards, USER, &mut Entropy(10));
    session
        .complete_recovery_material_request(request, result, &mut Entropy(0x91))
        .unwrap()
}

fn initialize<R: Repository>(
    session: &mut ResourceSession<R>,
    alice: &Actor,
    material: &RecoveryMaterial,
    entropy: &mut impl EntropySource,
) -> Result<(), IntentError> {
    let check =
        RecoveryMaterialCheck::new(material.receipt().material, &mut Entropy(0xa0)).unwrap();
    let proof = material
        .card()
        .phrase()
        .verify_recovery_material(&check)
        .unwrap();
    session.initialize_user_with_keys(
        &alice.genesis,
        alice.subject.user,
        IDENTITY_PROFILE,
        LocalUserKeys {
            signing: &alice.device,
            receiving: &alice.receiving,
            management: &alice.manager,
        },
        &proof,
        entropy,
    )?;
    Ok(())
}

fn private_key_records(alice: &Actor) -> [LocalRecordId; 3] {
    [
        LocalPrivateKeyId::DeviceSigning(alice.subject.device),
        LocalPrivateKeyId::Receiving(alice.genesis.device.receiving_public_key),
        LocalPrivateKeyId::Management {
            scope: alice.genesis.manager.scope,
            key: alice.genesis.manager.public_key,
        },
    ]
    .map(|key| {
        store_key().record_id(
            STORE,
            LocalRecordPurpose::SoftwarePrivateKey,
            &PrivateKeyBinding {
                subject: alice.subject,
                key,
            }
            .to_canonical_bytes(),
        )
    })
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn original_identity_transaction_recovers_the_handoff_at_every_seam_without_a_separate_completion_write()
 {
    for failure in 0..7 {
        let h = Harness::default();
        let mut session = h.create();
        let material = setup_material(&mut session);
        let alice = Actor::new(10);
        let identity = UserSetupIdentity {
            subject: alice.subject,
            genesis: alice.genesis.id(),
        };
        let before = h.repository.records.borrow().clone();
        if failure >= 5 {
            h.fault.set(Some(if failure == 5 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
        }
        assert!(
            initialize(
                &mut session,
                &alice,
                &material,
                &mut FailAfter(if failure < 5 { failure } else { 5 })
            )
            .is_err()
        );
        let submitted = h.repository.records.borrow().clone();
        if failure < 3 {
            assert_eq!(submitted, before);
            assert_eq!(session.user_setup_status().unwrap().unwrap().identity, None);
            initialize(&mut session, &alice, &material, &mut Entropy(0xb0)).unwrap();
        } else {
            assert_eq!(
                session.user_setup_status(),
                Err(IntentError::RecoveryRequired)
            );
        }
        drop((material, alice));
        session.recover(&mut Entropy(0xb1)).unwrap();
        assert_eq!(
            session.user_setup_status().unwrap().unwrap().identity,
            Some(identity)
        );
        assert_eq!(h.repository.records.borrow().len(), before.len() + 4);
        if failure == 6 {
            assert_eq!(*h.repository.records.borrow(), submitted);
        }
        let snapshot = h.repository.records.borrow().clone();
        let mut host = ResourceHost::from_session(session);
        assert_eq!(host.lock(), Ok(HostLockState::Locked));
        let attempt = host.begin_user_setup_unlock().unwrap();
        let status = host
            .complete_protected_user_setup_unlock(
                attempt,
                ProtectedStoreKey::system_software(STORE, store_key()),
                &mut Entropy(0xb2),
            )
            .unwrap();
        assert_eq!(status.identity, Some(identity));
        host.with_local_device(|session, caller, _| {
            assert_eq!(session.kernel()?.caller_subject(caller)?, identity.subject);
            Ok(())
        })
        .unwrap();
        assert_eq!(*h.repository.records.borrow(), snapshot);
        assert!(matches!(
            host.session_mut()
                .unwrap()
                .begin_recovery_material_request(),
            Err(IntentError::InvalidUserSetup)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn remote_genesis_or_orphan_keys_cannot_finish_handoff_and_an_old_handoff_cannot_override_retirement()
 {
    let alice = Actor::new(10);
    let h = Harness::default();
    let mut session = h.create();
    let material = setup_material(&mut session);
    let pending = h.repository.records.borrow().clone();
    initialize(&mut session, &alice, &material, &mut Entropy(0xa0)).unwrap();
    let keys =
        private_key_records(&alice).map(|key| (key, h.repository.records.borrow()[&key].clone()));
    drop(session);
    *h.repository.records.borrow_mut() = pending;
    let mut session =
        ResourceSession::open(h.repository(), STORE, store_key(), &mut Entropy(0xa1)).unwrap();
    session
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: Box::new(alice.genesis.clone()),
                expected_user: alice.subject.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut Entropy(0xa2),
        )
        .unwrap();
    assert_eq!(session.user_setup_status().unwrap().unwrap().identity, None);
    drop(session);
    // Copy only the three opaque key rows, not the local initialization entry.
    // A normal remote observation plus valid AEAD material is still not it.
    for (key, row) in keys {
        assert!(h.repository.records.borrow_mut().insert(key, row).is_none());
    }
    let snapshot = h.repository.records.borrow().clone();
    let mut host = ResourceHost::new(h.repository(), STORE);
    let attempt = host.begin_user_setup_unlock().unwrap();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            attempt,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut Entropy(0xa3)
        ),
        Err(HostError::Session(IntentError::InvalidUserSetup))
    );
    assert_eq!(*h.repository.records.borrow(), snapshot);

    let h = Harness::default();
    let mut session = h.create();
    let material = setup_material(&mut session);
    initialize(&mut session, &alice, &material, &mut Entropy(0xb0)).unwrap();
    let original = h.repository.records.borrow().clone();
    drop(session);
    for missing in private_key_records(&alice) {
        h.repository.records.borrow_mut().remove(&missing);
        let mut host = ResourceHost::new(h.repository(), STORE);
        let attempt = host.begin_user_setup_unlock().unwrap();
        assert!(
            host.complete_protected_user_setup_unlock(
                attempt,
                ProtectedStoreKey::system_software(STORE, store_key()),
                &mut Entropy(0xb1)
            )
            .is_err()
        );
        assert_eq!(host.lock_state(), HostLockState::Locked);
        drop(host);
        *h.repository.records.borrow_mut() = original.clone();
    }
    let mut session =
        ResourceSession::open(h.repository(), STORE, store_key(), &mut Entropy(0xb2)).unwrap();
    let next = protocol_crypto::DeviceSigningKey::generate(&mut Entropy(0x60)).unwrap();
    let subject = replica_kernel::Subject {
        user: alice.subject.user,
        device: protocol_crypto::DeviceSigner::device_id(&next),
    };
    let manager = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::User(subject.user),
        &mut Entropy(0x61),
    )
    .unwrap();
    let record = user_record(
        &alice,
        alice.genesis.id(),
        replica_kernel::identity::DeviceChanges {
            enroll: vec![
                replica_kernel::identity::DeviceRegistration::sign(
                    subject.user,
                    protocol_types::EndpointId::from_bytes([0x62; 32]),
                    [0x63; 32],
                    &next,
                )
                .unwrap(),
            ],
            retire: protocol_types::CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(replica_kernel::Appointment::new(1, subject, &manager).unwrap()),
        },
        1,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(record)),
            &mut Entropy(0xb1),
        )
        .unwrap();
    drop((material, session));
    let snapshot = h.repository.records.borrow().clone();
    let mut host = ResourceHost::new(h.repository(), STORE);
    let attempt = host.begin_user_setup_unlock().unwrap();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            attempt,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut Entropy(0xb2)
        ),
        Err(HostError::Session(IntentError::Rule(
            RuleError::DeviceRetired
        )))
    );
    assert_eq!(host.lock_state(), HostLockState::Locked);
    assert_eq!(*h.repository.records.borrow(), snapshot);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cancelled_replaced_foreign_locked_and_pre_replay_material_results_are_stale_before_any_io() {
    let h = Harness::default();
    let mut session = h.create();
    session
        .begin_user_setup(setup_request(), &mut Entropy(0x90))
        .unwrap();
    let mut cards = CardHost::default();
    let old = session.begin_recovery_material_request().unwrap();
    let result = old.resolve(&mut cards, USER, &mut Entropy(10));
    let current = session.begin_recovery_material_request().unwrap();
    let calls = h.calls.get();
    assert!(matches!(
        session.complete_recovery_material_request(old, result, &mut NeverEntropy),
        Err(IntentError::StaleRecoveryRequest)
    ));
    session.cancel_recovery_material_request(&current).unwrap();
    assert!(matches!(
        session.complete_recovery_material_request(
            current,
            Err(RecoveryMaterialError::OutcomeUnknown),
            &mut NeverEntropy
        ),
        Err(IntentError::StaleRecoveryRequest)
    ));
    assert_eq!(h.calls.get(), calls);

    let other = Harness::default();
    let mut foreign = other.create();
    foreign
        .begin_user_setup(setup_request(), &mut Entropy(0x91))
        .unwrap();
    let request = foreign.begin_recovery_material_request().unwrap();
    let active = session.begin_recovery_material_request().unwrap();
    let calls = h.calls.get();
    assert!(matches!(
        session.complete_recovery_material_request(
            request,
            Err(RecoveryMaterialError::OutcomeUnknown),
            &mut NeverEntropy
        ),
        Err(IntentError::StaleRecoveryRequest)
    ));
    assert_eq!(h.calls.get(), calls);
    session.cancel_recovery_material_request(&active).unwrap();

    let old = session.begin_recovery_material_request().unwrap();
    session.recover(&mut Entropy(0x92)).unwrap();
    let calls = h.calls.get();
    assert!(matches!(
        session.complete_recovery_material_request(
            old,
            Err(RecoveryMaterialError::Unavailable),
            &mut NeverEntropy
        ),
        Err(IntentError::StaleRecoveryRequest)
    ));
    let old = session.begin_recovery_material_request().unwrap();
    session.lock().unwrap();
    assert!(matches!(
        session.complete_recovery_material_request(
            old,
            Err(RecoveryMaterialError::Unavailable),
            &mut NeverEntropy
        ),
        Err(IntentError::StaleRecoveryRequest)
    ));
    assert_eq!(h.calls.get(), calls);
    let mut host = ResourceHost::from_session(session);
    assert_eq!(host.lock(), Ok(HostLockState::Locked));
    let attempt = host.begin_user_setup_unlock().unwrap();
    host.complete_protected_user_setup_unlock(
        attempt,
        ProtectedStoreKey::system_software(STORE, store_key()),
        &mut Entropy(0x93),
    )
    .unwrap();
    let session = host.session_mut().unwrap();
    let request = session.begin_recovery_material_request().unwrap();
    let result = request.resolve(&mut cards, USER, &mut NeverEntropy);
    let material = session
        .complete_recovery_material_request(request, result, &mut Entropy(0x94))
        .unwrap();
    assert_eq!(cards.provisions, 2);
    assert_eq!(
        session.user_setup_status().unwrap().unwrap().material,
        Some(material.receipt())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn each_approval_and_receipt_transaction_seam_recovers_original_progress_without_new_root_entropy()
{
    for receipt_phase in [false, true] {
        for boundary in 0..4 {
            let h = Harness::default();
            let mut session = h.create();
            let mut cards = CardHost::default();
            let request = if receipt_phase {
                session
                    .begin_user_setup(setup_request(), &mut Entropy(0x90))
                    .unwrap();
                Some(session.begin_recovery_material_request().unwrap())
            } else {
                None
            };
            let result = request
                .as_ref()
                .map(|request| request.resolve(&mut cards, USER, &mut Entropy(10)));
            let expected = result
                .as_ref()
                .map(|result| result.as_ref().unwrap().receipt());
            if boundary >= 2 {
                h.fault.set(Some(if boundary == 2 {
                    Fault::BeforeCommit
                } else {
                    Fault::AfterCommit
                }));
            }
            let mut entropy = FailAfter(if boundary < 2 { boundary } else { 2 });
            if let Some(request) = request {
                assert!(
                    session
                        .complete_recovery_material_request(request, result.unwrap(), &mut entropy)
                        .is_err()
                );
            } else {
                assert!(
                    session
                        .begin_user_setup(setup_request(), &mut entropy)
                        .is_err()
                );
            }
            let snapshot = h.repository.records.borrow().clone();
            assert_eq!(
                session.user_setup_status(),
                Err(IntentError::RecoveryRequired)
            );
            h.fault.set(Some(Fault::RecoveryBarrier));
            assert!(session.recover(&mut Entropy(0xa0)).is_err());
            session.recover(&mut Entropy(0xa1)).unwrap();
            if boundary == 3 {
                assert_eq!(*h.repository.records.borrow(), snapshot);
            }
            let status = session.user_setup_status().unwrap().unwrap();
            assert_eq!(status.request, setup_request());
            assert_eq!(status.material, expected);
            if receipt_phase {
                let request = session.begin_recovery_material_request().unwrap();
                assert_eq!(request.action(), RecoveryMaterialAction::Read);
                let result = request.resolve(&mut cards, USER, &mut NeverEntropy);
                assert_eq!(
                    session
                        .complete_recovery_material_request(request, result, &mut NeverEntropy)
                        .unwrap()
                        .receipt(),
                    expected.unwrap()
                );
                assert_eq!(cards.provisions, 1);
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_or_missing_recorded_material_never_replaces_the_root_or_initializes_another_user() {
    let h = Harness::default();
    let mut session = h.create();
    session
        .begin_user_setup(setup_request(), &mut Entropy(0x90))
        .unwrap();
    let mut cards = CardHost::default();
    let request = session.begin_recovery_material_request().unwrap();
    let result = request.resolve(&mut cards, USER, &mut Entropy(10));
    let material = session
        .complete_recovery_material_request(request, result, &mut Entropy(0x91))
        .unwrap();
    let expected = material.receipt();
    drop(material);
    let alice = Actor::new(20);
    let check = RecoveryMaterialCheck::new(
        RecoveryMaterialBinding {
            user: alice.genesis.user,
            profile: alice.genesis.profile,
            public_key: alice.genesis.recovery_public_key,
        },
        &mut Entropy(0x92),
    )
    .unwrap();
    let proof = alice.root.verify_recovery_material(&check).unwrap();
    let calls = h.calls.get();
    assert_eq!(
        session.initialize_user_with_keys(
            &alice.genesis,
            alice.subject.user,
            IDENTITY_PROFILE,
            LocalUserKeys {
                signing: &alice.device,
                receiving: &alice.receiving,
                management: &alice.manager
            },
            &proof,
            &mut NeverEntropy
        ),
        Err(IntentError::InvalidRecoveryMaterial)
    );
    assert_eq!(h.calls.get(), calls);

    for missing in [false, true] {
        let request = session.begin_recovery_material_request().unwrap();
        if missing {
            cards.bytes = None;
        } else {
            cards.bytes = Some(
                RecoveryCard::generate(
                    setup_request().operation,
                    IDENTITY_PROFILE,
                    &mut Entropy(20),
                )
                .unwrap()
                .expose_bytes(),
            );
        }
        let result = request.resolve(&mut cards, USER, &mut NeverEntropy);
        assert!(matches!(
            session.complete_recovery_material_request(request, result, &mut NeverEntropy),
            Err(IntentError::RecoveryMaterial(
                RecoveryMaterialError::InvalidMaterial | RecoveryMaterialError::UnknownMaterial
            ))
        ));
        assert_eq!(h.calls.get(), calls);
        assert_eq!(
            session.user_setup_status().unwrap().unwrap().material,
            Some(expected)
        );
    }
    let request = session.begin_recovery_material_request().unwrap();
    let replacement = RecoveryMaterial::from_persisted_card(
        TARGET,
        RecoveryCard::generate(
            setup_request().operation,
            IDENTITY_PROFILE,
            &mut Entropy(20),
        )
        .unwrap(),
    );
    assert!(matches!(
        session.complete_recovery_material_request(request, Ok(replacement), &mut NeverEntropy),
        Err(IntentError::UserSetupConflict)
    ));
    assert_eq!(h.calls.get(), calls);
    assert_eq!(cards.provisions, 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn setup_unlock_attempts_share_normal_lock_cancellation_and_wrong_store_barriers_without_an_empty_fallback()
 {
    let h = Harness::default();
    drop(h.create());
    let mut host = ResourceHost::new(h.repository(), STORE);
    let old = host.begin_user_setup_unlock().unwrap();
    let current = host.begin_user_setup_unlock().unwrap();
    let calls = h.calls.get();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            old,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut NeverEntropy
        ),
        Err(HostError::StaleUnlock)
    );
    host.cancel_user_setup_unlock(&current).unwrap();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            current,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut NeverEntropy
        ),
        Err(HostError::StaleUnlock)
    );
    let current = host.begin_user_setup_unlock().unwrap();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            current,
            ProtectedStoreKey::system_software(LocalStoreId::from_bytes([0; 32]), store_key()),
            &mut NeverEntropy
        ),
        Err(HostError::KeyHost(KeyHostError::WrongStore))
    );
    let old = host.begin_user_setup_unlock().unwrap();
    host.lock().unwrap();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            old,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut NeverEntropy
        ),
        Err(HostError::StaleUnlock)
    );
    assert_eq!(h.calls.get(), calls);
    let attempt = host.begin_user_setup_unlock().unwrap();
    assert_eq!(
        host.complete_protected_user_setup_unlock(
            attempt,
            ProtectedStoreKey::system_software(STORE, store_key()),
            &mut Entropy(0xa0)
        ),
        Err(HostError::Session(IntentError::InvalidUserSetup))
    );
    assert_eq!(host.lock_state(), HostLockState::Locked);
    assert_eq!(h.repository.records.borrow().len(), 2);
}
