use std::cell::{Cell, RefCell};
use std::rc::Rc;

use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable,
    ManagementSigningKey, PhaseSecret, seal_key_envelope,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::local::LocalRecordPurpose;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::keys::KeyDistribution;
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{Appointment, ControlTransition, Request, RuleError, SignedRequest, Subject};
use zeroize::Zeroizing;

use crate::support;
use support::*;

#[cfg(target_os = "linux")]
#[path = "phase_secrets/durable.rs"]
mod durable;

#[path = "phase_secrets/pending.rs"]
mod pending;

#[path = "phase_secrets/ancestry.rs"]
mod ancestry;

struct CountRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
    order: Option<Rc<RefCell<Vec<LocalRecordId>>>>,
}

impl Repository for CountRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        if let Some(order) = &self.order {
            order.borrow_mut().push(key);
        }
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

fn admit_distribution(
    session: &mut ResourceSession<impl Repository>,
    alice: &Actor,
    manager: &ManagementSigningKey,
    distribution: KeyDistribution,
) {
    let kernel = session.kernel().unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    let request = SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: authority.current_control().unwrap(),
            term: authority.manager().unwrap().term,
            requester: alice.reference(kernel),
            nonce: IntentNonce::from_bytes([0x70; 32]),
            action: DomainProposal {
                change: DomainChange::RotateSecret {
                    distribution: Box::new(distribution),
                },
                seal: protocol_types::seal::HistorySeal::empty(DOMAIN),
            },
        },
        &alice.device,
    )
    .unwrap();
    let caller = alice.caller(kernel);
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
}

fn rotate(
    session: &mut ResourceSession<impl Repository>,
    alice: &Actor,
    manager: &ManagementSigningKey,
    seed: u8,
) -> Zeroizing<[u8; 32]> {
    let kernel = session.kernel().unwrap();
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
    let expected = Zeroizing::new(*prepared.secret().expose_secret());
    admit_distribution(session, alice, manager, prepared.distribution().clone());
    expected
}

fn material_key(binding: &replica_kernel::keys::PhaseSecretBinding) -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::DomainPhaseSecret,
        &binding.to_canonical_bytes(),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn an_external_opened_view_cannot_commit_an_original_without_replayable_local_material() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository(repository.clone(), &[&alice], 0xf0);
    rotate(&mut session, &alice, &manager, 0x60);
    let caller = alice.caller(session.kernel().unwrap());
    let fact = file(session.kernel().unwrap(), &alice, vec![], 1);
    let prepared = session
        .kernel()
        .unwrap()
        .prepare_admission(&caller, &fact)
        .unwrap();
    let records = repository.records.borrow().clone();
    assert_eq!(
        session.commit_admission(prepared, &mut FailAfter(0, Entropy(0))),
        Err(IntentError::UnknownPhaseSecret)
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    assert_eq!(*repository.records.borrow(), records);
    assert!(
        !session
            .retention()
            .unwrap()
            .is_protected(ObjectId::from_bytes([1; 32]))
    );
    let status = session
        .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x85))
        .unwrap();
    let material = repository.records.borrow()[&material_key(&status.binding)].clone();
    let prepared = session
        .kernel()
        .unwrap()
        .prepare_admission(&caller, &fact)
        .unwrap();
    assert_eq!(
        session.commit_admission(prepared, &mut Entropy(0x86)),
        Ok(fact.id())
    );
    session.recover(&mut Entropy(0x90)).unwrap();
    drop(session.into_repository());
    let session =
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x91)).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let read = session
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        session.kernel().unwrap().read_fact(&read, fact.id()),
        Ok(&fact)
    );
    assert_eq!(
        repository.records.borrow()[&material_key(&status.binding)],
        material
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn one_exact_material_record_reopens_without_receiving_keys_or_persisted_capabilities() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let (mut session, manager) = setup_repository(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
            order: None,
        },
        &[&alice, &bob],
        0xf0,
    );
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    let expected = rotate(&mut session, &alice, &manager, 0x60);
    let caller = alice.caller(session.kernel().unwrap());
    let handle = session
        .kernel()
        .unwrap()
        .open_phase_secret_handle(&caller, DOMAIN)
        .unwrap();
    assert!(matches!(
        session.load_phase_secret(&caller, &handle),
        Err(IntentError::UnknownPhaseSecret)
    ));
    assert!(matches!(
        session.cache_current_phase_secret(&caller, DOMAIN, &bob.receiving, &mut Entropy(0x85)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::EnvelopeMismatch
        )))
    ));
    let status = session
        .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x85))
        .unwrap();
    let before = repository.records.borrow().clone();
    let other = bob.caller(session.kernel().unwrap());
    assert_eq!(
        session.cache_current_phase_secret(
            &other,
            DOMAIN,
            &bob.receiving,
            &mut FailAfter(0, Entropy(0x86))
        ),
        Ok(status.clone())
    );
    assert_eq!(*repository.records.borrow(), before);
    drop(session.into_repository());
    let session = ResourceSession::open(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
            order: None,
        },
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let fresh = alice.caller(session.kernel().unwrap());
    let before_reads = reads.get();
    assert!(matches!(
        session.load_phase_secret(&caller, &handle),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert!(matches!(
        session.load_phase_secret(&fresh, &handle),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(reads.get(), before_reads);
    for actor in [&alice, &bob] {
        let caller = actor.caller(session.kernel().unwrap());
        let handle = session
            .kernel()
            .unwrap()
            .open_phase_secret_handle(&caller, DOMAIN)
            .unwrap();
        assert_eq!(
            session.kernel().unwrap().phase_secret_binding(&handle),
            Ok(&status.binding)
        );
        let before_reads = reads.get();
        for _ in 0..8 {
            assert_eq!(
                session
                    .load_phase_secret(&caller, &handle)
                    .unwrap()
                    .expose_secret(),
                &*expected
            );
        }
        assert_eq!(reads.get(), before_reads + 8);
    }
    assert_eq!(*repository.records.borrow(), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lock_recovery_removal_and_retirement_stop_before_key_io_without_deleting_old_material() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for mode in 0..4 {
        let repository = TestRepository::default();
        let reads = Rc::new(Cell::new(0));
        let (mut session, manager) = setup_repository(
            CountRepository {
                inner: repository.clone(),
                reads: reads.clone(),
                order: None,
            },
            &[&alice, &bob],
            0xf0,
        );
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
        let owner = alice.caller(session.kernel().unwrap());
        let status = session
            .cache_current_phase_secret(&owner, DOMAIN, &alice.receiving, &mut Entropy(0x85))
            .unwrap();
        let key = material_key(&status.binding);
        let original = repository.records.borrow()[&key].clone();
        let caller = bob.caller(session.kernel().unwrap());
        let handle = session
            .kernel()
            .unwrap()
            .open_phase_secret_handle(&caller, DOMAIN)
            .unwrap();
        assert!(matches!(
            session.load_phase_secret(&owner, &handle),
            Err(IntentError::Rule(RuleError::WrongSubject))
        ));
        match mode {
            0 => session.lock().unwrap(),
            1 => session.recover(&mut Entropy(0x90)).unwrap(),
            2 => set_member(
                &mut session,
                &alice,
                &manager,
                bob.subject.user,
                None,
                vec![],
                2,
            ),
            _ => {
                let mut entropy = Entropy(0x98);
                let device = DeviceSigningKey::generate(&mut entropy).unwrap();
                let next = ManagementSigningKey::generate(
                    ControlScope::User(bob.subject.user),
                    &mut entropy,
                )
                .unwrap();
                let retirement = user_record(
                    &bob,
                    bob.genesis.id(),
                    DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                bob.subject.user,
                                EndpointId::from_bytes([0x98; 32]),
                                [0x99; 32],
                                &device,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![bob.subject.device]),
                        next_manager: Some(
                            Appointment::new(
                                1,
                                Subject {
                                    user: bob.subject.user,
                                    device: device.device_id(),
                                },
                                &next,
                            )
                            .unwrap(),
                        ),
                    },
                    2,
                );
                session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(retirement)),
                        &mut entropy,
                    )
                    .unwrap();
            }
        }
        let before_reads = reads.get();
        assert!(matches!(
            session.load_phase_secret(&caller, &handle),
            Err(IntentError::Rule(
                RuleError::Locked | RuleError::StaleGeneration | RuleError::DeviceRetired
            ))
        ));
        assert_eq!(reads.get(), before_reads);
        assert_eq!(repository.records.borrow()[&key], original);
        if mode == 2 {
            let next = rotate(&mut session, &alice, &manager, 0x70);
            let owner = alice.caller(session.kernel().unwrap());
            let new = session
                .cache_current_phase_secret(&owner, DOMAIN, &alice.receiving, &mut Entropy(0x95))
                .unwrap();
            assert_ne!(status.binding, new.binding);
            let handle = session
                .kernel()
                .unwrap()
                .open_phase_secret_handle(&owner, DOMAIN)
                .unwrap();
            assert_eq!(
                session
                    .load_phase_secret(&owner, &handle)
                    .unwrap()
                    .expose_secret(),
                &*next
            );
            assert_eq!(repository.records.borrow()[&key], original);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn material_and_observation_are_atomic_across_uncertain_commits_and_every_encryption_failure() {
    let alice = Actor::new(10);
    for mode in 0..5 {
        let fault = Rc::new(Cell::new(None));
        let (mut session, manager) = setup_repository(
            FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let expected = rotate(&mut session, &alice, &manager, 0x60);
        let caller = alice.caller(session.kernel().unwrap());
        let failed = if mode < 2 {
            fault.set(Some(if mode == 0 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            session.cache_current_phase_secret(
                &caller,
                DOMAIN,
                &alice.receiving,
                &mut Entropy(0x85),
            )
        } else {
            session.cache_current_phase_secret(
                &caller,
                DOMAIN,
                &alice.receiving,
                &mut FailAfter(mode - 2, Entropy(0x85)),
            )
        };
        assert!(failed.is_err());
        // Failing the first record seal has observed no new control or key
        // effect. Later failures retain an exact pending ciphertext/effect.
        assert_eq!(session.kernel().is_ok(), mode == 2);
        session.recover(&mut Entropy(0x90)).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        session
            .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x86))
            .unwrap();
        let handle = session
            .kernel()
            .unwrap()
            .open_phase_secret_handle(&caller, DOMAIN)
            .unwrap();
        assert_eq!(
            session
                .load_phase_secret(&caller, &handle)
                .unwrap()
                .expose_secret(),
            &*expected
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn complete_envelope_bytes_are_bound_and_conflicting_received_secrets_never_overwrite_material() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository(repository.clone(), &[&alice, &bob], 0xf0);
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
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
    let mut distribution = prepared.distribution().clone();
    let different = PhaseSecret::generate(&mut Entropy(0x99)).unwrap();
    let context = distribution.context();
    let replica_kernel::keys::KeyDistributionPayload::Inline(shard) = &mut distribution.payload
    else {
        unreachable!()
    };
    let envelope = shard
        .envelopes
        .iter_mut()
        .find(|envelope| envelope.recipient.user == bob.subject.user)
        .unwrap();
    *envelope = seal_key_envelope(
        &context,
        &envelope.recipient,
        &different,
        &mut Entropy(0x9a),
    )
    .unwrap();
    distribution.shards_root = shard.shard_leaf_id();
    // Valid AEAD under a complete signed plan still must match its single
    // signed secret commitment. This fails even on a device's first receipt.
    admit_distribution(&mut session, &alice, &manager, distribution);
    let caller = alice.caller(session.kernel().unwrap());
    let other = bob.caller(session.kernel().unwrap());
    let before = repository.records.borrow().clone();
    assert_eq!(
        session.cache_current_phase_secret(&other, DOMAIN, &bob.receiving, &mut Entropy(0x85)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::SecretCommitmentMismatch
        )))
    );
    assert_eq!(
        session.cache_current_phase_material(&other, DOMAIN, &bob.receiving, &mut Entropy(0x85)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::SecretCommitmentMismatch
        )))
    );
    assert_eq!(*repository.records.borrow(), before);
    let status = session
        .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x85))
        .unwrap();
    let before = repository.records.borrow().clone();
    assert_eq!(
        session.cache_current_phase_secret(&other, DOMAIN, &bob.receiving, &mut Entropy(0x86)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::SecretCommitmentMismatch
        )))
    );
    assert_eq!(
        session.cache_current_phase_material(&other, DOMAIN, &bob.receiving, &mut Entropy(0x86)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::SecretCommitmentMismatch
        )))
    );
    assert_eq!(*repository.records.borrow(), before);
    for mode in 0..7 {
        let mut bad = status.binding.clone();
        match mode {
            0 => bad.context.profile = ProtocolProfileId::from_bytes([0xff; 32]),
            1 => bad.context.domain = AccessDomainId::from_bytes([0xff; 32]),
            2 => bad.context.phase += 1,
            3 => bad.context.plan = KeyContextId::from_bytes([0xff; 32]),
            4 => bad.context.purpose = protocol_types::envelope::SecretPurpose::DomainIndex,
            5 => bad.distribution = ObjectId::from_bytes([0xff; 32]),
            _ => {
                bad.commitment =
                    protocol_types::envelope::PhaseSecretCommitment::from_bytes([0xff; 32]);
            }
        }
        assert!(
            session
                .kernel()
                .unwrap()
                .check_phase_secret_observation(alice.subject, &bad)
                .is_err()
        );
        assert!(
            session
                .kernel()
                .unwrap()
                .check_phase_material_observation(alice.subject, &bad)
                .is_err()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn phase_material_effects_are_confirmed_before_replaying_following_observations() {
    let alice = Actor::new(10);
    for mode in 0..6 {
        let repository = TestRepository::default();
        let (mut session, manager) = setup_repository(repository.clone(), &[&alice], 0xf0);
        rotate(&mut session, &alice, &manager, 0x60);
        let caller = alice.caller(session.kernel().unwrap());
        let status = if mode < 3 {
            session.cache_current_phase_secret(
                &caller,
                DOMAIN,
                &alice.receiving,
                &mut Entropy(0x85),
            )
        } else {
            let policy = session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap();
            session.cache_phase_material_at(
                &caller,
                DOMAIN,
                policy,
                &alice.receiving,
                &mut Entropy(0x85),
            )
        }
        .unwrap();
        let mode = mode % 3;
        session
            .cache_local_private_key(&caller, &alice.device, &mut Entropy(0x86))
            .unwrap();
        let following = {
            let records = repository.records.borrow();
            (1..=records.len() as u64)
                .map(|sequence| {
                    store_key().record_id(
                        STORE,
                        LocalRecordPurpose::SessionEntry,
                        &sequence.to_be_bytes(),
                    )
                })
                .rfind(|key| records.contains_key(key))
                .unwrap()
        };
        drop(session.into_repository());
        let key = material_key(&status.binding);
        if mode == 2 {
            repository
                .records
                .borrow_mut()
                .get_mut(&key)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        } else if mode == 1 {
            repository.records.borrow_mut().remove(&key).unwrap();
        }
        let order = Rc::new(RefCell::new(Vec::new()));
        let opened = ResourceSession::open(
            CountRepository {
                inner: repository,
                reads: Rc::new(Cell::new(0)),
                order: Some(order.clone()),
            },
            STORE,
            store_key(),
            &mut Entropy(0x90),
        );
        let order = order.borrow();
        let material_read = order.iter().position(|id| *id == key).unwrap();
        if mode == 0 {
            assert!(opened.is_ok());
            assert!(material_read < order.iter().position(|id| *id == following).unwrap());
        } else {
            assert!(matches!(opened, Err(IntentError::InvalidSessionState)));
            assert!(!order.contains(&following));
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authentic_phase_observation_without_its_own_material_effect_cannot_recover() {
    use protocol_types::codec::{Decoder, Encoder, SchemaVersion};
    use protocol_types::local::LocalRecordBinding;

    for explicit in [false, true] {
        let alice = Actor::new(10);
        let repository = TestRepository::default();
        let (mut session, manager) = setup_repository(repository.clone(), &[&alice], 0xf0);
        rotate(&mut session, &alice, &manager, 0x60);
        let caller = alice.caller(session.kernel().unwrap());
        let policy = session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        let status = if explicit {
            session.cache_phase_material_at(
                &caller,
                DOMAIN,
                policy,
                &alice.receiving,
                &mut Entropy(0x85),
            )
        } else {
            session.cache_current_phase_secret(
                &caller,
                DOMAIN,
                &alice.receiving,
                &mut Entropy(0x85),
            )
        }
        .unwrap();
        drop(session.into_repository());
        let original_material = repository.records.borrow()[&material_key(&status.binding)].clone();
        let frontier_key = store_key().record_id(
            STORE,
            LocalRecordPurpose::SessionFrontier,
            b"session-frontier-v1",
        );
        let frontier = repository.records.borrow()[&frontier_key].clone();
        let frontier_binding = LocalRecordBinding {
            store: STORE,
            record: frontier_key,
            revision: frontier.revision,
            purpose: LocalRecordPurpose::SessionFrontier,
        };
        let opened =
            protocol_crypto::open_local_record(&store_key(), frontier_binding, &frontier.value)
                .unwrap();
        let mut decoder = Decoder::new(opened.as_bytes());
        decoder.array(4).unwrap();
        SchemaVersion::decode(&mut decoder).unwrap();
        let count = decoder.unsigned().unwrap();
        let tail = ObjectId::decode(&mut decoder).unwrap();
        decoder.array(3).unwrap();
        let control = ObjectId::decode(&mut decoder).unwrap();
        let facts = decoder.unsigned().unwrap();
        let retention = decoder.unsigned().unwrap();
        decoder.finish().unwrap();
        let key = store_key().record_id(
            STORE,
            LocalRecordPurpose::SessionEntry,
            &count.to_be_bytes(),
        );
        let record = repository.records.borrow()[&key].clone();
        let binding = LocalRecordBinding {
            store: STORE,
            record: key,
            revision: record.revision,
            purpose: LocalRecordPurpose::SessionEntry,
        };
        let original =
            protocol_crypto::open_local_record(&store_key(), binding, &record.value).unwrap();
        assert_eq!(ObjectId::for_stored_object(original.as_bytes()), tail);
        let mut decoder = Decoder::new(original.as_bytes());
        decoder.array(4).unwrap();
        SchemaVersion::decode(&mut decoder).unwrap();
        let previous = ObjectId::decode(&mut decoder).unwrap();
        let mut entry = Encoder::default();
        entry.array(4);
        SchemaVersion.encode(&mut entry);
        previous.encode(&mut entry);
        entry.array(2);
        entry.unsigned(if explicit { 16 } else { 8 });
        entry.array(if explicit { 4 } else { 3 });
        SchemaVersion.encode(&mut entry);
        alice.subject.encode(&mut entry);
        if explicit {
            policy.encode(&mut entry);
        }
        status.binding.encode(&mut entry);
        entry.array(0);
        let entry = entry.into_bytes();
        repository.records.borrow_mut().get_mut(&key).unwrap().value =
            protocol_crypto::seal_local_record(&store_key(), binding, &entry, &mut Entropy(0x91))
                .unwrap();
        let mut frontier = Encoder::default();
        frontier.array(4);
        SchemaVersion.encode(&mut frontier);
        frontier.unsigned(count);
        ObjectId::for_stored_object(&entry).encode(&mut frontier);
        frontier.array(3);
        control.encode(&mut frontier);
        frontier.unsigned(facts);
        frontier.unsigned(retention);
        repository
            .records
            .borrow_mut()
            .get_mut(&frontier_key)
            .unwrap()
            .value = protocol_crypto::seal_local_record(
            &store_key(),
            frontier_binding,
            &frontier.into_bytes(),
            &mut Entropy(0x92),
        )
        .unwrap();
        assert!(matches!(
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xa0)),
            Err(IntentError::InvalidSessionState)
        ));
        assert_eq!(
            repository.records.borrow()[&material_key(&status.binding)],
            original_material
        );
    }
}
