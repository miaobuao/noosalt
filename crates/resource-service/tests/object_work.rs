use std::cell::Cell;
use std::rc::Rc;

use resource_core::identity::{DeviceChanges, DeviceRegistration};
use resource_core::repository::{
    ObjectRepository, Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use resource_core::retention::{ObjectState, RetentionError};
use resource_core::{Appointment, ControlTransition, LocalWorkHandle, RuleError, Subject};
use resource_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, ManagementSigningKey,
    seal_object,
};
use resource_service::{IntentError, ObjectWorkInput, ObjectWorkPhase, ResourceSession};
use resource_types::cipher::{CipherKind, CipherObjectV1};
use resource_types::control::ControlScope;
use resource_types::*;

mod support;
use support::objects::TestObjects;
use support::*;

#[path = "object_work/body.rs"]
mod body;

const WORK: ObjectWorkId = ObjectWorkId::from_bytes([0x81; 32]);
const BYTES: &[u8] = b"private original work\0\xff\x80, not an application format";

fn input(bytes: &[u8]) -> ObjectWorkInput<'_> {
    ObjectWorkInput {
        target: target(),
        base: None,
        kind: CipherKind::DataChunk,
        storage_children: CanonicalSet::new(vec![]),
        plaintext: bytes,
    }
}

fn handle(session: &ResourceSession<impl Repository>, actor: &Actor) -> LocalWorkHandle {
    let kernel = session.kernel().unwrap();
    kernel.open_local_work(&actor.caller(kernel)).unwrap()
}

struct NoEntropy;
impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        Err(EntropyUnavailable)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn work_retries_keep_exact_bytes_keys_and_base_and_compact_only_after_publication() {
    let alice = Actor::new(10);
    let (session, _) = setup(&[&alice]);
    let repository = session.into_repository();
    let mut session =
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let mut objects = TestObjects::default();
    let owner = handle(&session, &alice);
    let bytes = [0xff; 4096];
    let mut request = input(&bytes);
    request.base = Some(FileVersionId::from_fact_id(FactId::from_object_id(
        ObjectId::from_bytes([0x80; 32]),
    )));
    let staged = session
        .stage_object_work(&mut objects, &owner, WORK, &request, &mut Entropy(0x60))
        .unwrap();
    let stage_length = repository.records.borrow()[&work_key(alice.subject, WORK)]
        .value
        .ciphertext
        .len();
    assert_eq!(staged.phase, ObjectWorkPhase::Staged);
    assert_eq!(objects.publications.get(), 0);
    assert_eq!(
        session.retention().unwrap().object_state(staged.object),
        ObjectState::Missing
    );
    assert!(session.retention().unwrap().is_protected(staged.object));
    assert_eq!(
        session
            .read_object_work(&mut objects, &owner, WORK)
            .unwrap()
            .as_bytes(),
        bytes
    );
    assert_eq!(
        session.stage_object_work(&mut objects, &owner, WORK, &request, &mut NoEntropy),
        Ok(staged)
    );
    for field in 0..5 {
        let mut changed = input(&bytes);
        changed.base = request.base;
        match field {
            0 => changed.plaintext = b"different bytes",
            1 => changed.base = None,
            2 => changed.target.resource = ResourceId::from_bytes([0x01; 32]),
            3 => changed.kind = CipherKind::ManifestBranch,
            _ => {
                changed.storage_children = CanonicalSet::new(vec![ObjectId::from_bytes([0x02; 32])])
            }
        }
        assert_eq!(
            session.stage_object_work(&mut objects, &owner, WORK, &changed, &mut NoEntropy),
            Err(IntentError::ObjectWorkConflict)
        );
    }
    let published = session
        .publish_object_work(&mut objects, &owner, WORK, &mut Entropy(0x70))
        .unwrap();
    assert_eq!(published.object, staged.object);
    assert_eq!(published.phase, ObjectWorkPhase::Published);
    let compact_length = repository.records.borrow()[&work_key(alice.subject, WORK)]
        .value
        .ciphertext
        .len();
    assert!(stage_length - compact_length >= bytes.len());
    assert_eq!(
        session.stage_object_work(&mut objects, &owner, WORK, &request, &mut NoEntropy),
        Ok(published)
    );
    assert_eq!(
        session.advance_object_work(&mut objects, &owner, &mut NoEntropy),
        Ok(None)
    );
    assert_eq!(
        session
            .read_object_work(&mut objects, &owner, WORK)
            .unwrap()
            .as_bytes(),
        bytes
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    let plan = session
        .retention()
        .unwrap()
        .evaluate(&CanonicalSet::new(vec![staged.object]))
        .unwrap();
    assert_eq!(plan.objects().len(), 0);
    assert_eq!(
        session.object_work_ids(&owner).unwrap().collect::<Vec<_>>(),
        [WORK]
    );
    objects.bytes.borrow_mut().remove(&staged.object);
    assert!(matches!(
        session.read_object_work(&mut objects, &owner, WORK),
        Err(IntentError::MissingWorkObject)
    ));
    assert_eq!(
        session.publish_object_work(&mut objects, &owner, WORK, &mut NoEntropy),
        Err(IntentError::MissingWorkObject)
    );
    assert_eq!(session.object_work_status(&owner, WORK), Ok(published));
}

struct FaultAt {
    inner: TestRepository,
    remaining: Rc<Cell<Option<(u64, bool)>>>,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn publication_witness_sees_durable_key_material_and_entropy_loss_preserves_the_pending_effect() {
    struct FailAfter {
        entropy: Entropy,
        remaining: usize,
    }
    impl EntropySource for FailAfter {
        fn fill_256_bits(&mut self, bytes: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            self.remaining = self.remaining.checked_sub(1).ok_or(EntropyUnavailable)?;
            self.entropy.fill_256_bits(bytes)
        }
    }
    struct Witness<'a> {
        objects: TestObjects,
        metadata: TestRepository,
        actor: &'a Actor,
    }
    impl ObjectRepository for Witness<'_> {
        fn store_id(&self) -> LocalStoreId {
            self.objects.store_id()
        }
        fn recover(&mut self) -> Result<(), RepositoryError> {
            self.objects.recover()
        }
        fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
            self.objects.read(id)
        }
        fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
            self.objects.remove(id)
        }
        fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
            let durable = ResourceSession::open(
                self.metadata.clone(),
                STORE,
                store_key(),
                &mut Entropy(0x90),
            )
            .unwrap();
            let owner = handle(&durable, self.actor);
            let staged = durable.object_work_status(&owner, WORK).unwrap();
            assert_eq!(staged.phase, ObjectWorkPhase::Staged);
            assert_eq!(staged.object, object.id());
            assert!(durable.retention().unwrap().is_protected(object.id()));
            assert_eq!(
                durable
                    .read_object_work(&mut self.objects, &owner, WORK)
                    .unwrap()
                    .as_bytes(),
                BYTES
            );
            self.objects.publish(object)
        }
    }
    let alice = Actor::new(10);
    for publishing in [false, true] {
        // Before/after retaining the encrypted pending effect, not exhaustive
        // entropy counters duplicated across every workflow permutation.
        for successful_fills in [2, 3] {
            let (session, _) = setup(&[&alice]);
            let repository = session.into_repository();
            let mut session =
                ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90))
                    .unwrap();
            let owner = handle(&session, &alice);
            let mut objects = Witness {
                objects: TestObjects::default(),
                metadata: repository,
                actor: &alice,
            };
            let mut failing = FailAfter {
                entropy: Entropy(0x60),
                remaining: successful_fills,
            };
            let failed = if publishing {
                session
                    .stage_object_work(
                        &mut objects,
                        &owner,
                        WORK,
                        &input(BYTES),
                        &mut Entropy(0x60),
                    )
                    .unwrap();
                session.publish_object_work(&mut objects, &owner, WORK, &mut failing)
            } else {
                session.stage_object_work(&mut objects, &owner, WORK, &input(BYTES), &mut failing)
            };
            assert!(matches!(
                failed,
                Err(IntentError::Crypto(
                    resource_crypto::CryptoError::EntropyUnavailable
                ))
            ));
            if successful_fills == 2 {
                assert_eq!(
                    session.object_work_ids(&owner).unwrap().count(),
                    usize::from(publishing)
                );
                if !publishing {
                    continue;
                }
            } else {
                assert!(matches!(
                    session.object_work_ids(&owner),
                    Err(IntentError::RecoveryRequired)
                ));
                session.recover(&mut Entropy(0xa0)).unwrap();
            }
            let owner = handle(&session, &alice);
            assert_eq!(
                session
                    .read_object_work(&mut objects, &owner, WORK)
                    .unwrap()
                    .as_bytes(),
                BYTES
            );
            if session.object_work_status(&owner, WORK).unwrap().phase == ObjectWorkPhase::Staged {
                session
                    .advance_object_work(&mut objects, &owner, &mut Entropy(0xb0))
                    .unwrap()
                    .unwrap();
            }
            assert_eq!(
                session.object_work_status(&owner, WORK).unwrap().phase,
                ObjectWorkPhase::Published
            );
        }
    }
}
impl Repository for FaultAt {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        if let Some((remaining, committed)) = self.remaining.get() {
            if remaining == 1 {
                self.remaining.set(None);
                if committed {
                    self.inner.commit(transaction)?;
                }
                return Err(RepositoryError::OutcomeUnknown);
            }
            self.remaining.set(Some((remaining - 1, committed)));
        }
        self.inner.commit(transaction)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_metadata_seam_recovers_the_original_ciphertext_and_never_loses_the_key_source() {
    let alice = Actor::new(10);
    for seam in 0..3 {
        for committed in [false, true] {
            let repository = TestRepository::default();
            let fault = Rc::new(Cell::new(None));
            let (mut session, _) = setup_repository(
                FaultAt {
                    inner: repository.clone(),
                    remaining: fault.clone(),
                },
                &[&alice],
                0xf0,
            );
            let mut objects = TestObjects::default();
            let owner = handle(&session, &alice);
            let request = input(BYTES);
            let expected = seal_object(
                DOMAIN,
                request.kind,
                request.storage_children.clone(),
                BYTES,
                &mut Entropy(0x60),
            )
            .unwrap();
            if seam == 0 {
                fault.set(Some((1, committed)));
            }
            let result =
                session.stage_object_work(&mut objects, &owner, WORK, &request, &mut Entropy(0x60));
            if seam != 0 {
                result.unwrap();
                fault.set(Some((seam, committed)));
                assert!(matches!(
                    session.publish_object_work(&mut objects, &owner, WORK, &mut Entropy(0x70)),
                    Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
                ));
            } else {
                assert!(matches!(
                    result,
                    Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
                ));
            }
            assert!(matches!(
                session.object_work_status(&owner, WORK),
                Err(IntentError::RecoveryRequired)
            ));
            let reopened =
                ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
            let reopened_owner = handle(&reopened, &alice);
            if seam == 0 && !committed {
                assert_eq!(
                    reopened.object_work_ids(&reopened_owner).unwrap().count(),
                    0
                );
                assert!(
                    !reopened
                        .retention()
                        .unwrap()
                        .is_protected(expected.object.id())
                );
            } else {
                let status = reopened.object_work_status(&reopened_owner, WORK).unwrap();
                assert_eq!(status.object, expected.object.id());
                assert_eq!(
                    status.phase,
                    if seam == 2 && committed {
                        ObjectWorkPhase::Published
                    } else {
                        ObjectWorkPhase::Staged
                    }
                );
                assert_eq!(
                    reopened
                        .read_object_work(&mut objects, &reopened_owner, WORK)
                        .unwrap()
                        .as_bytes(),
                    BYTES
                );
                assert!(reopened.retention().unwrap().is_protected(status.object));
            }
            session.recover(&mut Entropy(0xa0)).unwrap();
            assert!(matches!(
                session.object_work_status(&owner, WORK),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
            let owner = handle(&session, &alice);
            let status = session.object_work_status(&owner, WORK).unwrap();
            assert_eq!(status.object, expected.object.id());
            let resumed = session
                .advance_object_work(&mut objects, &owner, &mut Entropy(0xb0))
                .unwrap();
            assert_eq!(resumed.is_some(), seam != 2);
            assert_eq!(objects.read(status.object), Ok(Some(expected.object)));
            assert_eq!(
                session
                    .read_object_work(&mut objects, &owner, WORK)
                    .unwrap()
                    .as_bytes(),
                BYTES
            );
            assert_eq!(
                session.advance_object_work(&mut objects, &owner, &mut NoEntropy),
                Ok(None)
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn publication_faults_leave_recoverable_work_and_namespace_mismatch_has_no_side_effects() {
    let alice = Actor::new(10);
    for fault in [
        Fault::BeforeCommit,
        Fault::AfterCommit,
        Fault::RecoveryBarrier,
    ] {
        let (mut session, _) = setup(&[&alice]);
        let owner = handle(&session, &alice);
        let mut objects = TestObjects::default();
        let mut foreign = TestObjects {
            namespace: Some(LocalStoreId::from_bytes([0xff; 32])),
            ..objects.clone()
        };
        assert_eq!(
            session.stage_object_work(&mut foreign, &owner, WORK, &input(BYTES), &mut NoEntropy),
            Err(IntentError::InvalidStore)
        );
        let status = session
            .stage_object_work(
                &mut objects,
                &owner,
                WORK,
                &input(BYTES),
                &mut Entropy(0x60),
            )
            .unwrap();
        objects.fault.set(Some(fault));
        assert!(matches!(
            session.advance_object_work(&mut objects, &owner, &mut Entropy(0x70)),
            Err(IntentError::Repository(_))
        ));
        assert_eq!(session.object_work_status(&owner, WORK), Ok(status));
        assert_eq!(
            session
                .read_object_work(&mut objects, &owner, WORK)
                .unwrap()
                .as_bytes(),
            BYTES
        );
        let mut session = ResourceSession::open(
            session.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let owner = handle(&session, &alice);
        let publications = objects.publications.get();
        assert_eq!(
            session.advance_object_work(&mut foreign, &owner, &mut NoEntropy),
            Err(IntentError::InvalidStore)
        );
        assert_eq!(objects.publications.get(), publications);
        let published = session
            .advance_object_work(&mut objects, &owner, &mut Entropy(0xa0))
            .unwrap()
            .unwrap();
        assert_eq!(published.object, status.object);
        assert_eq!(published.phase, ObjectWorkPhase::Published);
        assert_eq!(
            session
                .read_object_work(&mut objects, &owner, WORK)
                .unwrap()
                .as_bytes(),
            BYTES
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_work_survives_revocation_and_retirement_without_restoring_shared_access() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup(&[&alice, &bob]);
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(resource_core::authority::Role::Editor),
        vec![],
        1,
    );
    let old_reference = bob.reference(session.kernel().unwrap());
    let owner = handle(&session, &bob);
    let alice_work = handle(&session, &alice);
    let mut objects = TestObjects::default();
    let status = session
        .stage_object_work(
            &mut objects,
            &owner,
            WORK,
            &input(BYTES),
            &mut Entropy(0x60),
        )
        .unwrap();
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        None,
        vec![],
        2,
    );
    let next = DeviceSigningKey::generate(&mut Entropy(0x71)).unwrap();
    let next_subject = Subject {
        user: bob.subject.user,
        device: next.device_id(),
    };
    let manager =
        ManagementSigningKey::generate(ControlScope::User(bob.subject.user), &mut Entropy(0x72))
            .unwrap();
    let retirement = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    next_subject.user,
                    EndpointId::from_bytes([0x73; 32]),
                    [0x74; 32],
                    &next,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![bob.subject.device]),
            next_manager: Some(Appointment::new(1, next_subject, &manager).unwrap()),
        },
        3,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retirement)),
            &mut Entropy(0x75),
        )
        .unwrap();
    assert_eq!(
        session
            .read_object_work(&mut objects, &owner, WORK)
            .unwrap()
            .as_bytes(),
        BYTES
    );
    assert_eq!(
        session.object_work_status(&alice_work, WORK),
        Err(IntentError::UnknownObjectWork)
    );
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let kernel = session.kernel().unwrap();
    assert!(matches!(
        kernel.authenticate(bob.subject, &bob.device),
        Err(RuleError::DeviceRetired)
    ));
    let fresh_device = kernel.authenticate(next_subject, &next).unwrap();
    assert!(matches!(
        kernel.open_read(&fresh_device, DOMAIN, RESOURCE),
        Err(RuleError::NotAuthorized)
    ));
    let owner = kernel
        .authenticate_local_work(old_reference, &bob.device)
        .unwrap();
    assert_eq!(session.object_work_status(&owner, WORK), Ok(status));
    assert_eq!(
        session
            .advance_object_work(&mut objects, &owner, &mut Entropy(0xa0))
            .unwrap()
            .unwrap()
            .object,
        status.object
    );
    session.lock().unwrap();
    assert!(matches!(
        session.read_object_work(&mut objects, &owner, WORK),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    session.unlock(alice.subject, &alice.device).unwrap();
    assert!(matches!(
        session.read_object_work(&mut objects, &owner, WORK),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let owner = session
        .kernel()
        .unwrap()
        .authenticate_local_work(old_reference, &bob.device)
        .unwrap();
    assert_eq!(
        session
            .read_object_work(&mut objects, &owner, WORK)
            .unwrap()
            .as_bytes(),
        BYTES
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_or_rolled_back_work_records_do_not_recover_from_an_object_or_index_alone() {
    let alice = Actor::new(10);
    for missing in [false, true] {
        let (session, _) = setup(&[&alice]);
        let repository = session.into_repository();
        let mut session =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90))
                .unwrap();
        let owner = handle(&session, &alice);
        let mut objects = TestObjects::default();
        session
            .stage_object_work(
                &mut objects,
                &owner,
                WORK,
                &input(BYTES),
                &mut Entropy(0x60),
            )
            .unwrap();
        let key = work_key(alice.subject, WORK);
        let staged = repository.records.borrow()[&key].clone();
        session
            .publish_object_work(&mut objects, &owner, WORK, &mut Entropy(0x70))
            .unwrap();
        if missing {
            repository.records.borrow_mut().remove(&key);
        } else {
            repository.records.borrow_mut().insert(key, staged);
        }
        assert!(session.object_work_status(&owner, WORK).is_err());
        assert!(ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xa0)).is_err());
        assert_eq!(objects.bytes.borrow().len(), 1);
    }
    // A new private manifest cannot take references through durable Deleting.
    let (mut session, _) = setup(&[&alice]);
    let owner = handle(&session, &alice);
    let mut objects = TestObjects::default();
    let object = seal_object(
        DOMAIN,
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        BYTES,
        &mut Entropy(0x60),
    )
    .unwrap()
    .object;
    session
        .cache_object(&mut objects, &object, &mut Entropy(0x70))
        .unwrap();
    let plan = session
        .retention()
        .unwrap()
        .evaluate(&CanonicalSet::new(vec![object.id()]))
        .unwrap();
    session.begin_collection(plan, &mut Entropy(0x71)).unwrap();
    let request = ObjectWorkInput {
        kind: CipherKind::ManifestBranch,
        storage_children: CanonicalSet::new(vec![object.id()]),
        ..input(BYTES)
    };
    assert!(matches!(
        session.stage_object_work(&mut objects, &owner, WORK, &request, &mut Entropy(0x80)),
        Err(IntentError::Retention(RetentionError::ObjectDeleting(_)))
    ));
    assert_eq!(session.object_work_ids(&owner).unwrap().count(), 0);
}
