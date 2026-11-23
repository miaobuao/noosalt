use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{
    FileContentRef, FileIntentService, FileReadStep, FileWriteIntent, HostError, HostLockState,
    IntentError, LocalUserKeys, PrivateKeyBinding, ProtectedStoreKey, ResourceHost,
    ResourceSession,
};
use protocol_crypto::{
    DeviceSigningKey, EntropySource, EntropyUnavailable, ManagementSigner, ManagementSigningKey,
    ProtectablePrivateKey, RecoveryMaterialBinding, RecoveryMaterialCheck,
    VerifiedRecoveryMaterial,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_manifest};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{Appointment, Request, RuleError, SignedRequest};

use crate::support;
use support::*;

#[cfg(target_os = "linux")]
#[path = "private_keys/durable.rs"]
mod durable;
#[path = "private_keys/faults.rs"]
mod faults;

fn user_keys(actor: &Actor) -> LocalUserKeys<'_> {
    LocalUserKeys {
        signing: &actor.device,
        receiving: &actor.receiving,
        management: &actor.manager,
    }
}

fn recovery_proof(actor: &Actor) -> VerifiedRecoveryMaterial {
    let check = RecoveryMaterialCheck::new(
        RecoveryMaterialBinding {
            user: actor.genesis.user,
            profile: actor.genesis.profile,
            public_key: actor.genesis.recovery_public_key,
        },
        &mut Entropy(0x20),
    )
    .unwrap();
    actor.root.verify_recovery_material(&check).unwrap()
}

fn initialize<R: Repository>(
    session: &mut ResourceSession<R>,
    actor: &Actor,
    entropy: &mut impl EntropySource,
) {
    session
        .initialize_user_with_keys(
            &actor.genesis,
            actor.subject.user,
            IDENTITY_PROFILE,
            user_keys(actor),
            &recovery_proof(actor),
            entropy,
        )
        .unwrap();
}

fn local_setup<R: Repository>(
    repository: R,
    actors: &[&Actor],
) -> (ResourceSession<R>, ManagementSigningKey) {
    let mut session =
        ResourceSession::create(repository, STORE, store_key(), &mut Entropy(0xf0)).unwrap();
    for actor in actors {
        initialize(&mut session, actor, &mut Entropy(0x50));
    }
    let alice = actors[0];
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let genesis = DomainGenesis::sign(
        DOMAIN,
        alice.reference(session.kernel().unwrap()),
        Appointment::new(0, alice.subject, &manager).unwrap(),
        alice.reference(session.kernel().unwrap()),
        support::imports::index().commitment(),
        IntentNonce::from_bytes([0; 32]),
        &alice.device,
    )
    .unwrap();
    session
        .create_domain_with_index(
            &caller,
            &genesis,
            &support::imports::index(),
            &mut Entropy(0x60),
        )
        .unwrap();
    session
        .cache_local_private_key(&caller, &manager, &mut Entropy(0x61))
        .unwrap();
    (session, manager)
}

struct FailAfter {
    remaining: usize,
    entropy: Entropy,
}
impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, bytes: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.remaining == 0 {
            return Err(EntropyUnavailable);
        }
        self.remaining -= 1;
        self.entropy.fill_256_bits(bytes)
    }
}

fn no_entropy() -> FailAfter {
    FailAfter {
        remaining: 0,
        entropy: Entropy(0x70),
    }
}

struct CountRepository {
    inner: TestRepository,
    reads: Rc<Cell<u64>>,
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_host_restores_signing_receiving_and_management_without_external_private_key_copies() {
    const CONTENT: &[u8] = b"recovered receiving key";
    let alice = Actor::new(10);
    let subject = alice.subject;
    let recovery_public_key = alice.genesis.recovery_public_key;
    let repository = TestRepository::default();
    let (session, manager) = local_setup(repository.clone(), &[&alice]);
    drop(session);
    drop(manager);
    drop(alice);
    let mut host = ResourceHost::new(repository, STORE);
    let attempt = host.begin_unlock(subject).unwrap();
    host.complete_protected_local_unlock(
        attempt,
        ProtectedStoreKey::system_software(STORE, store_key()),
        &mut Entropy(0x80),
    )
    .unwrap();
    let mut objects = support::objects::TestObjects::default();
    let operation = OperationId::from_bytes([0x97; 32]);
    let (ready, binding, status, original) = host
        .with_local_device(|session, caller, signing| {
            let identity = session.kernel()?.identity(subject.user)?;
            assert_eq!(identity.recovery_public_key(), recovery_public_key);
            let next = DeviceSigningKey::generate(&mut Entropy(0x81))?;
            let request = SignedRequest::sign(
                Request {
                    scope: ControlScope::User(subject.user),
                    predecessor: identity.current_control()?,
                    term: identity.manager()?.term,
                    requester: identity.current_device(subject.device)?.reference(),
                    nonce: IntentNonce::from_bytes([1; 32]),
                    action: DeviceChanges {
                        enroll: vec![replica_kernel::identity::DeviceRegistration::sign(
                            subject.user,
                            EndpointId::from_bytes([0x82; 32]),
                            [0x83; 32],
                            &next,
                        )?],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                },
                signing,
            )?;
            session.issue_user_control_with_stored_key(caller, request, &mut Entropy(0x84))?;
            let distribution = session.prepare_key_distribution_with_stored_index(
                caller,
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([2; 32]),
                &mut Entropy(0x85),
            )?;
            let authority = session.kernel()?.authority(DOMAIN)?;
            let request = SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(DOMAIN),
                    predecessor: authority.current_control()?,
                    term: authority.manager()?.term,
                    requester: session
                        .kernel()?
                        .identity(subject.user)?
                        .current_device(subject.device)?
                        .reference(),
                    nonce: IntentNonce::from_bytes([3; 32]),
                    action: DomainProposal {
                        change: DomainChange::RotateSecret {
                            distribution: Box::new(distribution.distribution().clone()),
                        },
                        seal: protocol_types::seal::HistorySeal::empty(DOMAIN),
                    },
                },
                signing,
            )?;
            let record = session.issue_domain_control_with_stored_key(
                caller,
                request,
                &mut Entropy(0x86),
            )?;
            session.finish_domain(
                DOMAIN,
                DomainControlId::from_object_id(record.object_id()),
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
                &mut Entropy(0x87),
            )?;
            session.cache_current_phase_secret_with_stored_key(
                caller,
                DOMAIN,
                &mut Entropy(0x88),
            )?;
            session.cache_current_domain_index_key_with_stored_key(
                caller,
                DOMAIN,
                &mut Entropy(0x89),
            )?;
            let handle = session.kernel()?.open_phase_secret_handle(caller, DOMAIN)?;
            let secret = session.load_phase_secret(caller, &handle)?;
            assert!(secret.same_secret(distribution.secret()));
            let index_handle = session.kernel()?.open_domain_index_handle(caller, DOMAIN)?;
            let index = session.load_domain_index_key(caller, &index_handle)?;
            let chunk = replica_kernel::objects::seal_chunk(&index, CONTENT, &mut Entropy(0x8a))?;
            let handle = session.kernel()?.open_domain_index_handle(caller, DOMAIN)?;
            let recovered = session.load_domain_index_key(caller, &handle)?;
            assert_eq!(
                replica_kernel::objects::open_chunk(&chunk.object, &chunk.descriptor, &recovered)?
                    .as_bytes(),
                CONTENT
            );
            let mut entropy = Entropy(0x98);
            session.cache_object(&mut objects, &chunk.object, &mut entropy)?;
            let root = seal_manifest(
                DOMAIN,
                &ManifestNode::Leaf(vec![chunk.descriptor]),
                ManifestPosition::Root,
                &mut entropy,
            )?;
            session.cache_object(&mut objects, &root.object, &mut entropy)?;
            let mut files = FileIntentService::new();
            files.submit(
                session,
                caller,
                operation,
                FileWriteIntent::Create {
                    target: target(),
                    profile: PROFILE,
                    write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
                    content: FileContentRef::new(root.descriptor)?,
                },
                &mut entropy,
            )?;
            files.prepare(session, caller, operation, &mut entropy)?;
            let prepared =
                files.prepare_admission(session, caller, operation, signing, &mut entropy)?;
            let original = prepared.fact().original().clone();
            let mut validation = files.begin_file_commit(
                session,
                &mut objects,
                caller,
                operation,
                prepared,
                &index,
            )?;
            while files
                .advance_file_commit(session, &objects, caller, &mut validation)?
                .is_some()
            {}
            let status = files.commit_validated_file(
                session,
                &mut objects,
                caller,
                validation,
                &mut entropy,
            )?;
            let ready = session.open_crypto_ready(caller, DOMAIN)?;
            let binding = session.crypto_ready_binding(&ready)?.clone();
            session.key_envelope(&ready, subject)?;
            session.index_key_envelope(&ready, subject)?;
            Ok((ready, binding, status, original))
        })
        .unwrap();
    host.lock().unwrap();
    let mut called = false;
    assert_eq!(
        host.with_local_device(|_, _, _| {
            called = true;
            Ok(())
        }),
        Err(HostError::Locked)
    );
    assert!(!called);
    let attempt = host.begin_unlock(subject).unwrap();
    host.complete_local_unlock(attempt, store_key(), &mut Entropy(0xa0))
        .unwrap();
    host.with_local_device(|session, caller, _| {
        assert_eq!(
            session
                .kernel()?
                .identity(subject.user)?
                .recovery_public_key(),
            recovery_public_key
        );
        let handle = session.kernel()?.open_phase_secret_handle(caller, DOMAIN)?;
        session.load_phase_secret(caller, &handle)?;
        assert!(matches!(
            session.key_envelope(&ready, subject),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
        let reopened = session.open_crypto_ready(caller, DOMAIN)?;
        assert_eq!(session.crypto_ready_binding(&reopened)?, &binding);
        assert_eq!(
            FileIntentService::new().observe(session, caller, operation)?,
            status
        );
        let metadata = session.kernel()?.open_read(caller, DOMAIN, RESOURCE, &[])?;
        assert_eq!(
            session
                .kernel()?
                .read_fact(&metadata, original.id())?
                .original(),
            &original
        );
        let handle = session.kernel()?.open_domain_index_handle(caller, DOMAIN)?;
        let index = session.load_domain_index_key(caller, &handle)?;
        let mut stream = session.open_file_range(
            &mut objects,
            caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: original.id(),
                proofs: &[],
            },
            &index,
            0..CONTENT.len() as u64,
        )?;
        let mut bytes = Vec::new();
        loop {
            match session.read_file_range(&objects, caller, &mut stream)? {
                FileReadStep::Progress(_) => {}
                FileReadStep::Fragment(fragment) => bytes.extend_from_slice(fragment.as_bytes()),
                FileReadStep::Complete => break,
            }
        }
        session.finish_file_range(&objects, caller, stream)?;
        assert_eq!(bytes, CONTENT);
        Ok(())
    })
    .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_initialization_and_key_retries_do_not_reencrypt_or_append_an_observation() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, manager) = local_setup(repository.clone(), &[&alice]);
    let before = repository.records.borrow().clone();
    session
        .initialize_user_with_keys(
            &alice.genesis,
            alice.subject.user,
            IDENTITY_PROFILE,
            user_keys(&alice),
            &recovery_proof(&alice),
            &mut no_entropy(),
        )
        .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    for _ in 0..2 {
        session
            .cache_local_private_key(&caller, &alice.device, &mut no_entropy())
            .unwrap();
        session
            .cache_local_private_key(&caller, &alice.receiving, &mut no_entropy())
            .unwrap();
        session
            .cache_local_private_key(&caller, &manager, &mut no_entropy())
            .unwrap();
    }
    assert_eq!(*repository.records.borrow(), before);
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    let stale = host.begin_unlock(alice.subject).unwrap();
    host.lock().unwrap();
    assert!(matches!(
        host.complete_local_unlock(stale, store_key(), &mut no_entropy()),
        Err(HostError::StaleUnlock)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_initialization_requires_matching_recovery_material_before_storage_or_entropy() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let mut session = ResourceSession::create(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        STORE,
        store_key(),
        &mut Entropy(0xf0),
    )
    .unwrap();
    let correct = recovery_proof(&alice);
    let key = alice.root.recovery_receiving_key();
    let other = protocol_crypto::RecoveryReceivingKey::derive(&[0x91; 32]);
    let mut proofs = Vec::new();
    for field in 0..3 {
        let mut binding = correct.binding();
        match field {
            0 => binding.user = UserId::from_bytes([0; 32]),
            1 => binding.profile = IdentityProfileId::from_bytes([0; 32]),
            _ => binding.public_key = other.public_key(),
        }
        let check = RecoveryMaterialCheck::new(binding, &mut Entropy(0x30 + field)).unwrap();
        proofs.push(
            check
                .verify(if field == 2 { &other } else { &key })
                .unwrap(),
        );
    }
    for initialized in [false, true] {
        if initialized {
            session
                .initialize_user_with_keys(
                    &alice.genesis,
                    alice.subject.user,
                    IDENTITY_PROFILE,
                    user_keys(&alice),
                    &correct,
                    &mut Entropy(0x60),
                )
                .unwrap();
        }
        let before_reads = reads.get();
        let before_records = repository.records.borrow().clone();
        for proof in &proofs {
            assert_eq!(
                session.initialize_user_with_keys(
                    &alice.genesis,
                    alice.subject.user,
                    IDENTITY_PROFILE,
                    user_keys(&alice),
                    proof,
                    &mut no_entropy()
                ),
                Err(IntentError::InvalidRecoveryMaterial)
            );
            assert_eq!(reads.get(), before_reads);
            assert_eq!(*repository.records.borrow(), before_records);
        }
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .identity(alice.subject.user)
                .is_ok(),
            initialized
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn future_management_material_is_not_appointment_and_handoff_reuses_the_original_result_slot() {
    let alice = Actor::new(10);
    let (mut session, _) = local_setup(TestRepository::default(), &[&alice]);
    let next =
        ManagementSigningKey::generate(ControlScope::User(alice.subject.user), &mut Entropy(0x80))
            .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    session
        .cache_local_private_key(&caller, &next, &mut Entropy(0x81))
        .unwrap();
    let identity = session
        .kernel()
        .unwrap()
        .identity(alice.subject.user)
        .unwrap();
    assert_eq!(
        identity.manager().unwrap().public_key,
        alice.manager.public_key()
    );
    let request = SignedRequest::sign(
        Request {
            scope: ControlScope::User(alice.subject.user),
            predecessor: identity.current_control().unwrap(),
            term: 0,
            requester: alice.reference(session.kernel().unwrap()),
            nonce: IntentNonce::from_bytes([1; 32]),
            action: DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, alice.subject, &next).unwrap()),
            },
        },
        &alice.device,
    )
    .unwrap();
    let result = session
        .issue_user_control_with_stored_key(&caller, request.clone(), &mut Entropy(0x82))
        .unwrap();
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    drop(next);
    let attempt = host.begin_unlock(alice.subject).unwrap();
    host.complete_local_unlock(attempt, store_key(), &mut Entropy(0x90))
        .unwrap();
    host.with_local_device(|session, caller, signing| {
        assert_eq!(
            session.issue_user_control_with_stored_key(caller, request, &mut no_entropy())?,
            result
        );
        let identity = session.kernel()?.identity(alice.subject.user)?;
        let newer = DeviceSigningKey::generate(&mut Entropy(0x91))?;
        let request = SignedRequest::sign(
            Request {
                scope: ControlScope::User(alice.subject.user),
                predecessor: identity.current_control()?,
                term: 1,
                requester: identity.current_device(alice.subject.device)?.reference(),
                nonce: IntentNonce::from_bytes([2; 32]),
                action: DeviceChanges {
                    enroll: vec![replica_kernel::identity::DeviceRegistration::sign(
                        alice.subject.user,
                        EndpointId::from_bytes([0x92; 32]),
                        [0x93; 32],
                        &newer,
                    )?],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
            },
            signing,
        )?;
        session.issue_user_control_with_stored_key(caller, request, &mut Entropy(0x94))?;
        Ok(())
    })
    .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn key_observation_and_receipt_authorization_fail_before_private_repository_reads() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let reads = Rc::new(Cell::new(0));
    let (mut session, _) = local_setup(
        CountRepository {
            inner: TestRepository::default(),
            reads: reads.clone(),
        },
        &[&alice, &bob],
    );
    let caller = alice.caller(session.kernel().unwrap());
    let before = reads.get();
    assert_eq!(
        session.cache_local_private_key(&caller, &bob.device, &mut no_entropy()),
        Err(IntentError::Rule(RuleError::WrongSubject))
    );
    assert_eq!(
        session.cache_local_private_key(&caller, &bob.receiving, &mut no_entropy()),
        Err(IntentError::Rule(RuleError::WrongSubject))
    );
    let bob_caller = bob.caller(session.kernel().unwrap());
    assert!(matches!(
        session.cache_current_phase_secret_with_stored_key(&bob_caller, DOMAIN, &mut no_entropy()),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert!(matches!(
        session.cache_current_domain_index_key_with_stored_key(
            &bob_caller,
            DOMAIN,
            &mut no_entropy()
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!(reads.get(), before);
    session.lock().unwrap();
    assert_eq!(
        session.cache_local_private_key(&caller, &alice.device, &mut no_entropy()),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(
        session.initialize_user_with_keys(
            &alice.genesis,
            alice.subject.user,
            IDENTITY_PROFILE,
            user_keys(&alice),
            &recovery_proof(&alice),
            &mut no_entropy()
        ),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(reads.get(), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retired_local_signer_cannot_serve_shared_work_but_can_recover_its_original_private_input() {
    use replica_kernel::ControlTransition;
    use support::imports::{BYTES, IMPORT, assert_body, drain, handle, index, input};
    use support::objects::TestObjects;

    let alice = Actor::new(10);
    let (mut session, _) = local_setup(TestRepository::default(), &[&alice]);
    let original = alice.reference(session.kernel().unwrap());
    let owner = handle(&session, &alice);
    let key = index();
    session
        .begin_file_import(&owner, IMPORT, &input(&key), &mut Entropy(0x60))
        .unwrap();
    let receipt = session
        .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0x61))
        .unwrap();
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    let attempt = host.begin_unlock(alice.subject).unwrap();
    host.complete_local_unlock(attempt, store_key(), &mut Entropy(0x70))
        .unwrap();
    let next = DeviceSigningKey::generate(&mut Entropy(0x71)).unwrap();
    let next_subject = replica_kernel::Subject {
        user: alice.subject.user,
        device: protocol_crypto::DeviceSigner::device_id(&next),
    };
    let manager =
        ManagementSigningKey::generate(ControlScope::User(alice.subject.user), &mut Entropy(0x72))
            .unwrap();
    let record = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![
                replica_kernel::identity::DeviceRegistration::sign(
                    alice.subject.user,
                    EndpointId::from_bytes([0x73; 32]),
                    [0x74; 32],
                    &next,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(Appointment::new(1, next_subject, &manager).unwrap()),
        },
        1,
    );
    host.session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::ObserveUser(Box::new(record)),
            &mut Entropy(0x75),
        )
        .unwrap();
    let mut called = false;
    assert_eq!(
        host.with_local_device(|_, _, _| {
            called = true;
            Ok(())
        }),
        Err(HostError::Session(IntentError::Rule(
            RuleError::DeviceRetired
        )))
    );
    assert!(!called);
    host.lock().unwrap();
    let attempt = host.begin_unlock(alice.subject).unwrap();
    assert!(matches!(
        host.complete_local_unlock(attempt, store_key(), &mut Entropy(0x80)),
        Err(HostError::Session(IntentError::Rule(
            RuleError::DeviceRetired
        )))
    ));
    assert_eq!(host.lock_state(), HostLockState::Locked);
    let attempt = host.begin_unlock(next_subject).unwrap();
    assert!(matches!(
        host.complete_local_work_unlock(attempt, store_key(), original, &mut Entropy(0x90)),
        Err(HostError::Session(IntentError::Rule(
            RuleError::WrongSubject
        )))
    ));
    let attempt = host.begin_unlock(alice.subject).unwrap();
    let local = host
        .complete_protected_local_work_unlock(
            attempt,
            ProtectedStoreKey::system_software(STORE, store_key()),
            original,
            &mut Entropy(0xa0),
        )
        .unwrap();
    assert_eq!(
        host.session().unwrap().file_import_status(&owner, IMPORT),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(
        host.session()
            .unwrap()
            .file_import_status(&local, IMPORT)
            .unwrap(),
        receipt.status
    );
    assert!(matches!(
        host.with_local_device(|_, _, _| Ok(())),
        Err(HostError::Session(IntentError::Rule(
            RuleError::DeviceRetired
        )))
    ));
    host.with_local_work(|session, handle| {
        session.finish_file_import(handle, IMPORT, &mut Entropy(0xb0))?;
        let mut objects = TestObjects::default();
        drain(session, &mut objects, handle, &mut Entropy(0xb1));
        assert_body(session, &mut objects, handle, BYTES);
        Ok(())
    })
    .unwrap();
    host.lock().unwrap();
    assert!(matches!(
        host.with_local_work(|_, _| Ok(())),
        Err(HostError::Locked)
    ));
}
