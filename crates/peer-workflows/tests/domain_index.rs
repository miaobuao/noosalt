use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, DomainIndexKey, EntropySource, EntropyUnavailable,
    LocalStoreKey, ManagementSigningKey, seal_index_envelope,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::local::LocalRecordPurpose;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::keys::{DomainIndexBinding, KeyDistribution};
use replica_kernel::objects::{open_chunk, seal_chunk};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{Appointment, ControlRecord, ControlTransition, RuleError, Subject};

use crate::support;
use support::*;

#[cfg(target_os = "linux")]
#[path = "domain_index/durable.rs"]
mod durable;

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

fn initialize<R: Repository>(repository: R, actors: &[&Actor]) -> ResourceSession<R> {
    let mut session =
        ResourceSession::create(repository, STORE, store_key(), &mut Entropy(0xf0)).unwrap();
    initialize_users(&mut session, actors);
    session
}

fn initialize_users(session: &mut ResourceSession<impl Repository>, actors: &[&Actor]) {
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
}

fn genesis(
    session: &ResourceSession<impl Repository>,
    owner: &Actor,
    index: &DomainIndexKey,
) -> (DomainGenesis, ManagementSigningKey) {
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(index.domain()), &mut Entropy(0xe0))
            .unwrap();
    let reference = owner.reference(session.kernel().unwrap());
    let genesis = DomainGenesis::sign(
        index.domain(),
        reference,
        Appointment::new(0, owner.subject, &manager).unwrap(),
        reference,
        index.commitment(),
        IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    (genesis, manager)
}

fn load(
    session: &ResourceSession<impl Repository>,
    actor: &Actor,
    domain: AccessDomainId,
) -> DomainIndexKey {
    let kernel = session.kernel().unwrap();
    let caller = actor.caller(kernel);
    let handle = kernel.open_domain_index_handle(&caller, domain).unwrap();
    session.load_domain_index_key(&caller, &handle).unwrap()
}

fn distribute(
    session: &mut ResourceSession<impl Repository>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    index: &DomainIndexKey,
    seed: u8,
) -> ControlRecord<DomainProposal> {
    let kernel = session.kernel().unwrap();
    let prepared = kernel
        .prepare_key_distribution(
            &owner.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            index,
            &mut Entropy(seed),
        )
        .unwrap();
    admit_distribution(session, owner, manager, prepared.distribution().clone())
}

fn admit_distribution(
    session: &mut ResourceSession<impl Repository>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    distribution: KeyDistribution,
) -> ControlRecord<DomainProposal> {
    let kernel = session.kernel().unwrap();
    let request = domain_record(
        kernel,
        owner,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(distribution),
        },
        vec![],
        0x70,
    )
    .request;
    let caller = owner.caller(kernel);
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
    record
}

fn material_key(binding: &DomainIndexBinding) -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::DomainIndexKey,
        &binding.to_canonical_bytes(),
    )
}

fn apply_domain(
    session: &mut ResourceSession<impl Repository>,
    record: ControlRecord<DomainProposal>,
    entropy: &mut impl EntropySource,
) {
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(ControlTransition::ObserveDomain(Box::new(record)), entropy)
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            entropy,
        )
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independently_received_key_reopens_and_remains_stable_across_membership_and_secret_changes() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let original = DomainIndexKey::generate(DOMAIN, &mut Entropy(0x31)).unwrap();
    let mut owner = initialize(TestRepository::default(), &[&alice, &bob]);
    let (genesis, manager) = genesis(&owner, &alice, &original);
    let caller = alice.caller(owner.kernel().unwrap());
    let created = owner
        .create_domain_with_index(&caller, &genesis, &original, &mut Entropy(0x50))
        .unwrap();
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let remote_store = LocalStoreId::from_bytes([0x43; 32]);
    let remote_key = || LocalStoreKey::from_bytes([0x44; 32]);
    let mut remote = ResourceSession::create(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        remote_store,
        remote_key(),
        &mut Entropy(0xf0),
    )
    .unwrap();
    initialize_users(&mut remote, &[&alice, &bob]);
    remote
        .apply_control(
            ControlTransition::CreateDomain(Box::new(genesis)),
            &mut Entropy(0x51),
        )
        .unwrap();
    let record = domain_record(
        owner.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        vec![],
        1,
    );
    apply_domain(&mut owner, record.clone(), &mut Entropy(0x52));
    apply_domain(&mut remote, record, &mut Entropy(0x52));
    // No phase distribution exists yet. The creator can still recover the
    // stable index material to prepare it without any receiving private key.
    let recovered = load(&owner, &alice, DOMAIN);
    let record = distribute(&mut owner, &alice, &manager, &recovered, 0x60);
    apply_domain(&mut remote, record, &mut Entropy(0x61));
    let old_caller = bob.caller(remote.kernel().unwrap());
    let old_handle = remote
        .kernel()
        .unwrap()
        .open_domain_index_handle(&old_caller, DOMAIN)
        .unwrap();
    assert!(matches!(
        remote.load_domain_index_key(&old_caller, &old_handle),
        Err(IntentError::UnknownDomainIndexKey)
    ));
    assert!(matches!(
        remote.cache_current_domain_index_key(
            &old_caller,
            DOMAIN,
            &alice.receiving,
            &mut Entropy(0x62)
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::EnvelopeMismatch
        )))
    ));
    let received = remote
        .cache_current_domain_index_key(&old_caller, DOMAIN, &bob.receiving, &mut Entropy(0x63))
        .unwrap();
    assert_eq!(received, created);
    let key = remote_key().record_id(
        remote_store,
        LocalRecordPurpose::DomainIndexKey,
        &received.binding.to_canonical_bytes(),
    );
    assert_ne!(key, material_key(&created.binding));
    let original_row = repository.records.borrow()[&key].clone();
    let snapshot = repository.records.borrow().clone();
    assert_eq!(
        remote.cache_current_domain_index_key(
            &old_caller,
            DOMAIN,
            &bob.receiving,
            &mut FailAfter(0, Entropy(0x64))
        ),
        Ok(received.clone())
    );
    assert_eq!(*repository.records.borrow(), snapshot);
    drop(remote.into_repository());
    let mut remote = ResourceSession::open(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        remote_store,
        remote_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let caller = bob.caller(remote.kernel().unwrap());
    let before = reads.get();
    assert!(matches!(
        remote.load_domain_index_key(&caller, &old_handle),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(reads.get(), before);
    let handle = remote
        .kernel()
        .unwrap()
        .open_domain_index_handle(&caller, DOMAIN)
        .unwrap();
    for _ in 0..8 {
        let index = remote.load_domain_index_key(&caller, &handle).unwrap();
        assert_eq!(index.expose_secret(), original.expose_secret());
        assert_eq!(index.chunking_seed(), original.chunking_seed());
    }
    assert_eq!(reads.get() - before, 8);
    let body = seal_chunk(&original, b"shared binary\0\xff", &mut Entropy(0x70)).unwrap();
    assert_eq!(
        open_chunk(&body.object, &body.descriptor, &load(&remote, &bob, DOMAIN))
            .unwrap()
            .as_bytes(),
        b"shared binary\0\xff"
    );
    let record = domain_record(
        owner.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![],
        2,
    );
    apply_domain(&mut owner, record.clone(), &mut Entropy(0x71));
    apply_domain(&mut remote, record, &mut Entropy(0x71));
    assert_eq!(
        load(&remote, &alice, DOMAIN).expose_secret(),
        original.expose_secret()
    );
    let before = reads.get();
    assert!(remote.load_domain_index_key(&caller, &handle).is_err());
    assert!(matches!(
        remote
            .kernel()
            .unwrap()
            .open_domain_index_handle(&caller, DOMAIN),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(reads.get(), before);
    let record = distribute(
        &mut owner,
        &alice,
        &manager,
        &load(&remote, &alice, DOMAIN),
        0x72,
    );
    apply_domain(&mut remote, record, &mut Entropy(0x73));
    let caller = alice.caller(remote.kernel().unwrap());
    assert_eq!(
        remote.cache_current_domain_index_key(
            &caller,
            DOMAIN,
            &alice.receiving,
            &mut FailAfter(0, Entropy(0x74))
        ),
        Ok(received)
    );
    assert_eq!(repository.records.borrow()[&key], original_row);
    drop(remote.into_repository());
    let remote =
        ResourceSession::open(repository, remote_store, remote_key(), &mut Entropy(0x95)).unwrap();
    assert_eq!(
        load(&remote, &alice, DOMAIN).expose_secret(),
        original.expose_secret()
    );
    assert!(matches!(
        remote
            .kernel()
            .unwrap()
            .open_domain_index_handle(&bob.caller(remote.kernel().unwrap()), DOMAIN),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn original_generation_and_received_material_are_atomic_at_all_encryption_and_commit_boundaries() {
    let alice = Actor::new(10);
    for creation in [false, true] {
        for mode in 0..5 {
            let fault = Rc::new(Cell::new(None));
            let repository = TestRepository::default();
            let mut session = initialize(
                FaultRepository {
                    inner: repository.clone(),
                    fault: fault.clone(),
                },
                &[&alice],
            );
            let index = DomainIndexKey::generate(DOMAIN, &mut Entropy(0x31)).unwrap();
            let (genesis, manager) = genesis(&session, &alice, &index);
            if !creation {
                session
                    .apply_control(
                        ControlTransition::CreateDomain(Box::new(genesis.clone())),
                        &mut Entropy(0x50),
                    )
                    .unwrap();
                distribute(&mut session, &alice, &manager, &index, 0x60);
            }
            let caller = alice.caller(session.kernel().unwrap());
            let mut entropy =
                FailAfter(if mode < 2 { usize::MAX } else { mode - 2 }, Entropy(0x80));
            if mode < 2 {
                fault.set(Some(if mode == 0 {
                    Fault::BeforeCommit
                } else {
                    Fault::AfterCommit
                }));
            }
            let failed = if creation {
                session.create_domain_with_index(&caller, &genesis, &index, &mut entropy)
            } else {
                session.cache_current_domain_index_key(
                    &caller,
                    DOMAIN,
                    &alice.receiving,
                    &mut entropy,
                )
            };
            assert!(failed.is_err());
            assert_eq!(session.kernel().is_ok(), mode == 2);
            session.recover(&mut Entropy(0x90)).unwrap();
            let caller = alice.caller(session.kernel().unwrap());
            let status = if creation {
                session.create_domain_with_index(&caller, &genesis, &index, &mut Entropy(0x81))
            } else {
                session.cache_current_domain_index_key(
                    &caller,
                    DOMAIN,
                    &alice.receiving,
                    &mut Entropy(0x81),
                )
            }
            .unwrap();
            let records = repository.records.borrow().clone();
            assert_eq!(
                load(&session, &alice, DOMAIN).expose_secret(),
                index.expose_secret()
            );
            if creation {
                assert_eq!(
                    session.create_domain_with_index(
                        &caller,
                        &genesis,
                        &index,
                        &mut FailAfter(0, Entropy(0x82))
                    ),
                    Ok(status)
                );
            }
            assert_eq!(*repository.records.borrow(), records);
            drop(session.into_repository());
            let session =
                ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x94)).unwrap();
            assert_eq!(
                load(&session, &alice, DOMAIN).expose_secret(),
                index.expose_secret()
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_subject_lock_recovery_removal_and_retirement_fail_before_material_io_without_erasing_it() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for mode in 0..4 {
        let repository = TestRepository::default();
        let reads = Rc::new(Cell::new(0));
        let (mut session, manager) = setup_repository(
            CountRepository {
                inner: repository.clone(),
                reads: reads.clone(),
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
        distribute(
            &mut session,
            &alice,
            &manager,
            &support::imports::index(),
            0x60,
        );
        let owner = alice.caller(session.kernel().unwrap());
        let status = session
            .cache_current_domain_index_key(&owner, DOMAIN, &alice.receiving, &mut Entropy(0x80))
            .unwrap();
        let key = material_key(&status.binding);
        let row = repository.records.borrow()[&key].clone();
        let caller = bob.caller(session.kernel().unwrap());
        let handle = session
            .kernel()
            .unwrap()
            .open_domain_index_handle(&caller, DOMAIN)
            .unwrap();
        let before = reads.get();
        assert!(matches!(
            session.load_domain_index_key(&owner, &handle),
            Err(IntentError::Rule(RuleError::WrongSubject))
        ));
        assert_eq!(reads.get(), before);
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
                let record = user_record(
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
                        ControlTransition::ObserveUser(Box::new(record)),
                        &mut entropy,
                    )
                    .unwrap();
            }
        }
        let before = reads.get();
        assert!(matches!(
            session.load_domain_index_key(&caller, &handle),
            Err(IntentError::Rule(
                RuleError::Locked | RuleError::StaleGeneration | RuleError::DeviceRetired
            ))
        ));
        assert_eq!(reads.get(), before);
        assert_eq!(repository.records.borrow()[&key], row);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn valid_but_inconsistent_index_envelopes_and_tampered_sources_cannot_create_or_replace_material() {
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
            &support::imports::index(),
            &mut Entropy(0x60),
        )
        .unwrap();
    let mut distribution = prepared.distribution().clone();
    let context = distribution.index_context();
    let replica_kernel::keys::KeyDistributionPayload::Inline(shard) = &mut distribution.payload
    else {
        unreachable!()
    };
    let envelope = shard
        .index_envelopes
        .iter_mut()
        .find(|e| e.recipient.user == bob.subject.user)
        .unwrap();
    *envelope = seal_index_envelope(
        &context,
        &envelope.recipient,
        &DomainIndexKey::from_bytes(DOMAIN, [0x32; 32]),
        &mut Entropy(0x65),
    )
    .unwrap();
    distribution.shards_root = shard.shard_leaf_id();
    admit_distribution(&mut session, &alice, &manager, distribution);
    let caller = bob.caller(session.kernel().unwrap());
    let snapshot = repository.records.borrow().clone();
    assert_eq!(
        session.cache_current_domain_index_key(&caller, DOMAIN, &bob.receiving, &mut Entropy(0x80)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::IndexCommitmentMismatch
        )))
    );
    assert_eq!(*repository.records.borrow(), snapshot);
    let owner = alice.caller(session.kernel().unwrap());
    let status = session
        .cache_current_domain_index_key(&owner, DOMAIN, &alice.receiving, &mut Entropy(0x81))
        .unwrap();
    let snapshot = repository.records.borrow().clone();
    assert_eq!(
        session.cache_current_domain_index_key(&caller, DOMAIN, &bob.receiving, &mut Entropy(0x82)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::IndexCommitmentMismatch
        )))
    );
    assert_eq!(*repository.records.borrow(), snapshot);
    let kernel = session.kernel().unwrap();
    let phase = kernel.open_phase_secret_handle(&owner, DOMAIN).unwrap();
    let source = kernel.phase_secret_binding(&phase).unwrap();
    for mode in 0..8 {
        let mut binding = status.binding.clone();
        let mut source = source.clone();
        match mode {
            0 => binding.domain = AccessDomainId::from_bytes([0xff; 32]),
            1 => {
                binding.genesis = DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32]))
            }
            2 => {
                binding.commitment =
                    protocol_types::envelope::DomainIndexCommitment::from_bytes([0xff; 32])
            }
            3 => source.context.phase += 1,
            4 => source.context.profile = ProtocolProfileId::from_bytes([0xff; 32]),
            5 => source.context.plan = KeyContextId::from_bytes([0xff; 32]),
            6 => source.context.purpose = protocol_types::envelope::SecretPurpose::DomainIndex,
            _ => source.distribution = ObjectId::from_bytes([0xff; 32]),
        }
        assert!(
            kernel
                .check_domain_index_observation(alice.subject, &binding, &source)
                .is_err()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_or_changed_acknowledged_material_is_not_recovered_as_an_empty_cache() {
    let alice = Actor::new(10);
    for creation in [false, true] {
        for corrupt in 0..3 {
            let repository = TestRepository::default();
            let mut session = initialize(repository.clone(), &[&alice]);
            let index = DomainIndexKey::generate(DOMAIN, &mut Entropy(0x31)).unwrap();
            let (genesis, manager) = genesis(&session, &alice, &index);
            let caller = alice.caller(session.kernel().unwrap());
            let status = if creation {
                session
                    .create_domain_with_index(&caller, &genesis, &index, &mut Entropy(0x50))
                    .unwrap()
            } else {
                session
                    .apply_control(
                        ControlTransition::CreateDomain(Box::new(genesis)),
                        &mut Entropy(0x50),
                    )
                    .unwrap();
                distribute(&mut session, &alice, &manager, &index, 0x60);
                session
                    .cache_current_domain_index_key(
                        &caller,
                        DOMAIN,
                        &alice.receiving,
                        &mut Entropy(0x80),
                    )
                    .unwrap()
            };
            let key = material_key(&status.binding);
            match corrupt {
                0 => {
                    repository.records.borrow_mut().remove(&key);
                }
                1 => {
                    repository
                        .records
                        .borrow_mut()
                        .get_mut(&key)
                        .unwrap()
                        .value
                        .ciphertext[0] ^= 1;
                }
                _ => {
                    repository
                        .records
                        .borrow_mut()
                        .get_mut(&key)
                        .unwrap()
                        .revision = protocol_types::local::RecordRevision::FIRST.next().unwrap();
                }
            }
            drop(session.into_repository());
            assert!(
                ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).is_err()
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn equal_members_do_not_share_domain_keys_and_genesis_cannot_be_changed_after_signing() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let mut session = initialize(repository.clone(), &[&alice]);
    let mut entropy = Entropy(0x31);
    let keys = [
        DomainIndexKey::generate(DOMAIN, &mut entropy).unwrap(),
        DomainIndexKey::generate(AccessDomainId::from_bytes([0xa1; 32]), &mut entropy).unwrap(),
    ];
    assert_ne!(keys[0].expose_secret(), keys[1].expose_secret());
    assert_ne!(keys[0].chunking_seed(), keys[1].chunking_seed());
    let caller = alice.caller(session.kernel().unwrap());
    for index in &keys {
        let (genesis, _) = genesis(&session, &alice, index);
        let mut changed = genesis.clone();
        let replacement = DomainIndexKey::from_bytes(index.domain(), [0x99; 32]);
        changed.index_commitment = replacement.commitment();
        let before = repository.records.borrow().clone();
        assert!(matches!(
            session.create_domain_with_index(&caller, &changed, &replacement, &mut Entropy(0x50)),
            Err(IntentError::Rule(RuleError::Crypto(
                CryptoError::InvalidSignature
            )))
        ));
        assert_eq!(*repository.records.borrow(), before);
        assert!(
            session
                .create_domain_with_index(
                    &caller,
                    &genesis,
                    &replacement,
                    &mut FailAfter(0, Entropy(0x51))
                )
                .is_err()
        );
        session
            .create_domain_with_index(&caller, &genesis, index, &mut Entropy(0x52))
            .unwrap();
        assert_eq!(
            load(&session, &alice, index.domain()).expose_secret(),
            index.expose_secret()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn next_distribution_requires_original_material_and_current_management_before_key_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for missing in [false, true] {
        let repository = TestRepository::default();
        let reads = Rc::new(Cell::new(0));
        let mut session = initialize(
            CountRepository {
                inner: repository.clone(),
                reads: reads.clone(),
            },
            &[&alice, &bob],
        );
        let index = DomainIndexKey::generate(DOMAIN, &mut Entropy(0x31)).unwrap();
        let (genesis, manager) = genesis(&session, &alice, &index);
        let caller = alice.caller(session.kernel().unwrap());
        if missing {
            session
                .apply_control(
                    ControlTransition::CreateDomain(Box::new(genesis)),
                    &mut Entropy(0x50),
                )
                .unwrap();
        } else {
            session
                .create_domain_with_index(&caller, &genesis, &index, &mut Entropy(0x50))
                .unwrap();
        }
        drop(index);
        set_member(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(Role::Viewer),
            vec![],
            1,
        );
        let mut session = ResourceSession::open(
            session.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let records = repository.records.borrow().clone();
        let before = reads.get();
        assert!(matches!(
            session.prepare_key_distribution_with_stored_index(
                &caller,
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([2; 32]),
                &mut FailAfter(0, Entropy(0x60)),
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
        let viewer = bob.caller(session.kernel().unwrap());
        assert!(matches!(
            session.prepare_key_distribution_with_stored_index(
                &viewer,
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([2; 32]),
                &mut FailAfter(0, Entropy(0x60)),
            ),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
        assert_eq!(reads.get(), before);
        let owner = alice.caller(session.kernel().unwrap());
        let result = session.prepare_key_distribution_with_stored_index(
            &owner,
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([2; 32]),
            &mut FailAfter(0, Entropy(0x60)),
        );
        if missing {
            assert!(matches!(result, Err(IntentError::UnknownDomainIndexKey)));
        } else {
            assert!(matches!(
                result,
                Err(IntentError::Rule(RuleError::Crypto(
                    CryptoError::EntropyUnavailable
                )))
            ));
            let prepared = session
                .prepare_key_distribution_with_stored_index(
                    &owner,
                    DOMAIN,
                    PROFILE,
                    IntentNonce::from_bytes([2; 32]),
                    &mut Entropy(0x60),
                )
                .unwrap();
            assert_eq!(prepared.distribution().recipient_count, 2);
            assert_eq!(prepared.distribution().domain, DOMAIN);
        }
        assert!(matches!(
            session.open_crypto_ready(&owner, DOMAIN),
            Err(IntentError::Rule(RuleError::WaitingKeys))
        ));
        assert_eq!(*repository.records.borrow(), records);
        session.lock().unwrap();
        let before = reads.get();
        assert!(matches!(
            session.prepare_key_distribution_with_stored_index(
                &owner,
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([2; 32]),
                &mut FailAfter(0, Entropy(0x60)),
            ),
            Err(IntentError::Rule(RuleError::Locked))
        ));
        assert_eq!(reads.get(), before);
    }
}
