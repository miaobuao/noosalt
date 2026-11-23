use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{CryptoError, EntropySource, EntropyUnavailable, seal_object};
use protocol_types::cipher::{CipherKind, CipherObjectV1};
use protocol_types::*;
use replica_kernel::RuleError;
use replica_kernel::files::ResourceMetadata;
use replica_kernel::repository::{ObjectRepository, RepositoryError};
use replica_kernel::retention::{ObjectState, ProtectionReason, ProtectionRoot, RetentionError};

use crate::support;
use support::objects::TestObjects;
use support::*;

fn object(seed: u8, children: Vec<ObjectId>) -> CipherObjectV1 {
    seal_object(
        DOMAIN,
        if children.is_empty() {
            CipherKind::DataChunk
        } else {
            CipherKind::ManifestBranch
        },
        CanonicalSet::new(children),
        b"opaque cache bytes",
        &mut Entropy(seed),
    )
    .unwrap()
    .object
}

fn root(seed: u8, object: ObjectId) -> ProtectionRoot {
    ProtectionRoot {
        id: RetentionRootId::from_bytes([seed; 32]),
        reason: ProtectionReason::OfflineAvailability,
        objects: CanonicalSet::new(vec![object]),
    }
}

fn selected(ids: Vec<ObjectId>) -> CanonicalSet<ObjectId> {
    CanonicalSet::new(ids)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn another_installations_repository_cannot_publish_or_complete_our_deletion() {
    let mut entropy = Entropy(0x60);
    let mut session =
        ResourceSession::create(TestRepository::default(), STORE, store_key(), &mut entropy)
            .unwrap();
    let mut objects = TestObjects::default();
    let mut foreign = TestObjects {
        namespace: Some(LocalStoreId::from_bytes([0xff; 32])),
        ..objects.clone()
    };
    let object = object(1, vec![]);
    let id = object.id();
    for protected in [false, true] {
        let result = if protected {
            session.publish_object(&mut foreign, &object, &mut entropy)
        } else {
            session.cache_object(&mut foreign, &object, &mut entropy)
        };
        assert_eq!(result, Err(IntentError::InvalidStore));
    }
    assert_eq!(objects.publications.get(), 0);
    session
        .cache_object(&mut objects, &object, &mut entropy)
        .unwrap();
    let plan = session
        .retention()
        .unwrap()
        .evaluate(&selected(vec![id]))
        .unwrap();
    let ticket = session
        .begin_collection(plan, &mut entropy)
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(
        session.evict_object(&mut foreign, ticket, &mut entropy),
        Err(IntentError::InvalidStore)
    );
    assert_eq!(
        session.advance_collection(&mut foreign, &mut entropy),
        Err(IntentError::InvalidStore)
    );
    assert_eq!(objects.removals.get(), 0);
    assert_eq!(objects.read(id), Ok(Some(object)));
    assert_eq!(
        session.retention().unwrap().object_state(id),
        ObjectState::Deleting
    );
    assert_eq!(
        session.advance_collection(&mut objects, &mut entropy),
        Ok(Some(id))
    );
    assert_eq!(objects.removals.get(), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cached_graphs_respect_read_leases_protection_and_deleting_without_granting_access() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = TestObjects::default();
    let mut entropy = Entropy(0x60);
    let leaf = object(1, vec![]);
    let parent = object(2, vec![leaf.id()]);
    let unrelated = object(3, vec![]);
    for object in [&parent, &leaf, &unrelated] {
        session
            .cache_object(&mut objects, object, &mut entropy)
            .unwrap();
    }
    let mut fact = file(session.kernel().unwrap(), &alice, vec![], 0)
        .body()
        .clone();
    let ResourceMetadata::File(version) = &mut fact.metadata else {
        unreachable!()
    };
    version.content = content(parent.id(), version.content.length());
    let fact = seal_fact(session.kernel().unwrap(), &alice, fact);
    session
        .retain_history_candidate(fact.original(), &mut entropy)
        .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let reader = session
        .kernel()
        .unwrap()
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[],
            },
        )
        .unwrap();
    let all = selected(vec![parent.id(), leaf.id()]);
    let stale = session.retention().unwrap().evaluate(&all).unwrap();
    let unrelated_plan = session
        .retention()
        .unwrap()
        .evaluate(&selected(vec![unrelated.id()]))
        .unwrap();
    let lease = session.acquire_file_lease(&reader).unwrap();
    assert!(matches!(
        session.begin_collection(stale, &mut entropy),
        Err(IntentError::Retention(RetentionError::StalePlan))
    ));
    let plan = session.retention().unwrap().evaluate(&all).unwrap();
    assert_eq!(plan.objects().len(), 0);
    assert!(
        session
            .begin_collection(plan, &mut entropy)
            .unwrap()
            .is_empty()
    );
    let ticket = session
        .begin_collection(unrelated_plan, &mut entropy)
        .unwrap()
        .pop()
        .unwrap();
    session
        .evict_object(&mut objects, ticket, &mut entropy)
        .unwrap();
    assert_eq!(objects.removals.get(), 1);
    session.lock().unwrap();
    assert!(matches!(
        session.acquire_file_lease(&reader),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    session.release_object_lease(lease).unwrap();
    session.unlock(alice.subject, &alice.device).unwrap();
    assert!(matches!(
        session.acquire_file_lease(&reader),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let caller = alice.caller(session.kernel().unwrap());
    let reader = session
        .kernel()
        .unwrap()
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[],
            },
        )
        .unwrap();
    session
        .protect_objects(root(1, leaf.id()), &mut entropy)
        .unwrap();
    let plan = session.retention().unwrap().evaluate(&all).unwrap();
    assert_eq!(plan.objects().collect::<Vec<_>>(), [parent.id()]);
    let ticket = session
        .begin_collection(plan, &mut entropy)
        .unwrap()
        .pop()
        .unwrap();
    let old = session
        .retention()
        .unwrap()
        .resume_deletion(parent.id())
        .unwrap();
    assert!(
        matches!(session.acquire_file_lease(&reader), Err(IntentError::Retention(RetentionError::ObjectDeleting(id))) if id == parent.id())
    );
    let publications = objects.publications.get();
    for candidate in [&parent, &object(4, vec![parent.id()])] {
        assert!(
            matches!(session.cache_object(&mut objects, candidate, &mut entropy), Err(IntentError::Retention(RetentionError::ObjectDeleting(id))) if id == parent.id())
        );
    }
    assert_eq!(objects.publications.get(), publications);
    assert!(matches!(
        session.protect_objects(root(2, parent.id()), &mut entropy),
        Err(IntentError::Retention(RetentionError::ObjectDeleting(_)))
    ));
    assert!(matches!(
        session.extend_protection(
            RetentionRootId::from_bytes([1; 32]),
            selected(vec![parent.id()]),
            &mut entropy
        ),
        Err(IntentError::Retention(RetentionError::ObjectDeleting(_)))
    ));
    session
        .evict_object(&mut objects, ticket, &mut entropy)
        .unwrap();
    assert_eq!(objects.read(leaf.id()), Ok(Some(leaf)));
    let ResourceMetadata::File(expected) = &fact.body().metadata else {
        unreachable!()
    };
    assert_eq!(
        session.kernel().unwrap().read_file_version(&reader),
        Ok(expected)
    );
    session
        .cache_object(&mut objects, &parent, &mut entropy)
        .unwrap();
    let removals = objects.removals.get();
    assert_eq!(
        session.evict_object(&mut objects, old, &mut entropy),
        Err(IntentError::Retention(RetentionError::StaleDeletion))
    );
    assert_eq!(objects.removals.get(), removals);
    assert_eq!(objects.read(parent.id()), Ok(Some(parent)));
    let lease = session.acquire_file_lease(&reader).unwrap();
    session.recover(&mut entropy).unwrap();
    assert_eq!(
        session.release_object_lease(lease),
        Err(IntentError::Retention(RetentionError::StaleLease))
    );
    assert!(matches!(
        session.acquire_file_lease(&reader),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_mark_and_completion_commits_recover_exactly_the_durable_selection() {
    let object = object(1, vec![]);
    let id = object.id();
    for finishing in [false, true] {
        for committed in [false, true] {
            let repository = TestRepository::default();
            let fault = Rc::new(Cell::new(None));
            let mut entropy = Entropy(0x60);
            let mut session = ResourceSession::create(
                FaultRepository {
                    inner: repository.clone(),
                    fault: fault.clone(),
                },
                STORE,
                store_key(),
                &mut entropy,
            )
            .unwrap();
            let mut objects = TestObjects::default();
            session
                .cache_object(&mut objects, &object, &mut entropy)
                .unwrap();
            let plan = session
                .retention()
                .unwrap()
                .evaluate(&selected(vec![id]))
                .unwrap();
            let stale_plan = session
                .retention()
                .unwrap()
                .evaluate(&selected(vec![id]))
                .unwrap();
            let ticket = if finishing {
                Some(
                    session
                        .begin_collection(plan, &mut entropy)
                        .unwrap()
                        .pop()
                        .unwrap(),
                )
            } else {
                fault.set(Some(if committed {
                    Fault::AfterCommit
                } else {
                    Fault::BeforeCommit
                }));
                assert!(matches!(
                    session.begin_collection(plan, &mut entropy),
                    Err(IntentError::Repository(_))
                ));
                None
            };
            if let Some(ticket) = ticket {
                fault.set(Some(if committed {
                    Fault::AfterCommit
                } else {
                    Fault::BeforeCommit
                }));
                assert!(matches!(
                    session.evict_object(&mut objects, ticket, &mut entropy),
                    Err(IntentError::Repository(_))
                ));
            }
            assert!(matches!(
                session.retention(),
                Err(IntentError::RecoveryRequired)
            ));
            assert_eq!(objects.removals.get(), u64::from(finishing));
            let reopened =
                ResourceSession::open(repository, STORE, store_key(), &mut entropy).unwrap();
            let expected = match (finishing, committed) {
                (false, false) => ObjectState::Present,
                (true, true) => ObjectState::Missing,
                _ => ObjectState::Deleting,
            };
            assert_eq!(reopened.retention().unwrap().object_state(id), expected);
            assert_eq!(
                reopened.retention().unwrap().pending_deletions().len(),
                usize::from(expected == ObjectState::Deleting)
            );
            fault.set(Some(Fault::RecoveryBarrier));
            assert_eq!(
                session.recover(&mut entropy),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            );
            session.recover(&mut entropy).unwrap();
            assert_eq!(
                session.retention().unwrap().object_state(id),
                if finishing {
                    ObjectState::Missing
                } else {
                    ObjectState::Deleting
                }
            );
            assert!(matches!(
                session.begin_collection(stale_plan, &mut entropy),
                Err(IntentError::Retention(RetentionError::StalePlan))
            ));
            if !finishing {
                assert_eq!(
                    session.advance_collection(&mut objects, &mut entropy),
                    Ok(Some(id))
                );
            }
            assert_eq!(
                session.retention().unwrap().object_state(id),
                ObjectState::Missing
            );
            assert_eq!(session.retention().unwrap().pending_deletions().len(), 0);
            assert_eq!(objects.read(id), Ok(None));
            assert_eq!(
                session.advance_collection(&mut objects, &mut entropy),
                Ok(None)
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_unlink_keeps_deleting_across_restart_and_retry_never_needs_a_new_decision() {
    let object = object(1, vec![]);
    let id = object.id();
    for fault in [
        Fault::BeforeCommit,
        Fault::AfterCommit,
        Fault::RecoveryBarrier,
    ] {
        let mut entropy = Entropy(0x60);
        let mut session =
            ResourceSession::create(TestRepository::default(), STORE, store_key(), &mut entropy)
                .unwrap();
        let mut objects = TestObjects::default();
        session
            .cache_object(&mut objects, &object, &mut entropy)
            .unwrap();
        let plan = session
            .retention()
            .unwrap()
            .evaluate(&selected(vec![id]))
            .unwrap();
        let ticket = session
            .begin_collection(plan, &mut entropy)
            .unwrap()
            .pop()
            .unwrap();
        objects.fault.set(Some(fault));
        assert!(matches!(
            session.evict_object(&mut objects, ticket, &mut entropy),
            Err(IntentError::Repository(_))
        ));
        assert_eq!(
            session.retention().unwrap().object_state(id),
            ObjectState::Deleting
        );
        let mut session =
            ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy)
                .unwrap();
        assert_eq!(
            session
                .retention()
                .unwrap()
                .pending_deletions()
                .collect::<Vec<_>>(),
            [id]
        );
        assert!(matches!(
            session.protect_objects(root(1, id), &mut entropy),
            Err(IntentError::Retention(RetentionError::ObjectDeleting(_)))
        ));
        assert_eq!(
            session.advance_collection(&mut objects, &mut entropy),
            Ok(Some(id))
        );
        assert_eq!(
            session.retention().unwrap().object_state(id),
            ObjectState::Missing
        );
        assert_eq!(objects.read(id), Ok(None));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn no_unlink_occurs_before_the_durable_mark_and_lost_encryption_does_not_drop_completion() {
    struct NoEntropy;
    impl EntropySource for NoEntropy {
        fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            Err(EntropyUnavailable)
        }
    }
    struct GuardedObjects {
        objects: TestObjects,
        metadata: TestRepository,
    }
    impl ObjectRepository for GuardedObjects {
        fn store_id(&self) -> LocalStoreId {
            self.objects.store_id()
        }

        fn recover(&mut self) -> Result<(), RepositoryError> {
            self.objects.recover()
        }
        fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
            self.objects.read(id)
        }
        fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
            self.objects.publish(object)
        }
        fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
            let durable = ResourceSession::open(
                self.metadata.clone(),
                STORE,
                store_key(),
                &mut Entropy(0x90),
            )
            .unwrap();
            assert_eq!(
                durable.retention().unwrap().object_state(id),
                ObjectState::Deleting
            );
            self.objects.remove(id)
        }
    }
    let repository = TestRepository::default();
    let mut entropy = Entropy(0x60);
    let mut session =
        ResourceSession::create(repository.clone(), STORE, store_key(), &mut entropy).unwrap();
    let mut objects = GuardedObjects {
        objects: TestObjects::default(),
        metadata: repository,
    };
    let object = object(1, vec![]);
    let id = object.id();
    session
        .cache_object(&mut objects, &object, &mut entropy)
        .unwrap();
    let plan = session
        .retention()
        .unwrap()
        .evaluate(&selected(vec![id]))
        .unwrap();
    assert!(matches!(
        session.begin_collection(plan, &mut NoEntropy),
        Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
    ));
    assert_eq!(objects.objects.removals.get(), 0);
    assert!(matches!(
        session.retention(),
        Err(IntentError::RecoveryRequired)
    ));
    session.recover(&mut entropy).unwrap();
    let ticket = session.retention().unwrap().resume_deletion(id).unwrap();
    assert_eq!(
        session.evict_object(&mut objects, ticket, &mut NoEntropy),
        Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
    );
    assert_eq!(objects.objects.removals.get(), 1);
    assert_eq!(objects.read(id), Ok(None));
    session.recover(&mut entropy).unwrap();
    assert_eq!(
        session.retention().unwrap().object_state(id),
        ObjectState::Missing
    );
    assert_eq!(objects.objects.removals.get(), 1);
}
