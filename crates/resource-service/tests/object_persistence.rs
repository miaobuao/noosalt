use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use resource_core::repository::{ObjectRepository, RepositoryError};
use resource_core::retention::{ObjectState, ProtectionReason, ProtectionRoot, RetentionError};
use resource_crypto::{SealedObject, seal_object};
use resource_service::{IntentError, ResourceSession};
use resource_types::cipher::{CipherKind, CipherObjectV1};
use resource_types::*;

mod support;
use support::*;

#[derive(Clone, Default)]
struct Objects {
    bytes: Rc<RefCell<BTreeMap<ObjectId, CipherObjectV1>>>,
    fault: Rc<Cell<Option<Fault>>>,
}

impl ObjectRepository for Objects {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        if matches!(self.fault.get(), Some(Fault::RecoveryBarrier)) {
            self.fault.take();
            Err(RepositoryError::Unavailable)
        } else {
            Ok(())
        }
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        Ok(self.bytes.borrow().get(&id).cloned())
    }

    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        let fault = self.fault.take();
        if matches!(fault, Some(Fault::BeforeCommit)) {
            return Err(RepositoryError::Unavailable);
        }
        let id = object.id();
        self.bytes
            .borrow_mut()
            .entry(id)
            .or_insert_with(|| object.clone());
        if matches!(fault, Some(Fault::AfterCommit)) {
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(id)
    }
}

const ROOT: RetentionRootId = RetentionRootId::from_bytes([0x81; 32]);

fn sealed(seed: u8, children: Vec<ObjectId>) -> SealedObject {
    seal_object(
        DOMAIN,
        if children.is_empty() {
            CipherKind::DataChunk
        } else {
            CipherKind::ManifestBranch
        },
        CanonicalSet::new(children),
        b"opaque private bytes\0\xff",
        &mut Entropy(seed),
    )
    .unwrap()
}

fn root(object: ObjectId) -> ProtectionRoot {
    ProtectionRoot {
        id: ROOT,
        reason: ProtectionReason::UnfinishedOperation,
        objects: CanonicalSet::new(vec![object]),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn durable_protection_precedes_object_bytes_and_index_recovery_rebuilds_the_exact_closure() {
    let repository = TestRepository::default();
    let mut session =
        ResourceSession::create(repository.clone(), STORE, store_key(), &mut Entropy(0x90))
            .unwrap();
    let mut objects = Objects::default();
    let leaf = sealed(0x10, vec![]);
    let branch = sealed(0x20, vec![leaf.object.id()]);
    let mut entropy = Entropy(0x60);
    assert_eq!(
        session.publish_object(&mut objects, &branch.object, &mut entropy),
        Err(IntentError::UnprotectedObject)
    );
    assert!(objects.bytes.borrow().is_empty());
    session
        .protect_objects(root(branch.object.id()), &mut entropy)
        .unwrap();
    let before = repository.records.borrow().clone();
    session
        .protect_objects(root(branch.object.id()), &mut entropy)
        .unwrap();
    assert_eq!(*repository.records.borrow(), before);
    session
        .publish_object(&mut objects, &branch.object, &mut entropy)
        .unwrap();
    assert_eq!(
        session
            .retention()
            .unwrap()
            .object_state(branch.object.id()),
        ObjectState::Present
    );
    assert!(session.retention().unwrap().is_protected(leaf.object.id()));
    assert!(
        matches!(session.retention().unwrap().evaluate(&CanonicalSet::new(vec![branch.object.id()])), Err(RetentionError::IncompleteClosure(id)) if id == leaf.object.id())
    );
    let mut session =
        ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy).unwrap();
    assert_eq!(
        session.retention().unwrap().object_state(leaf.object.id()),
        ObjectState::Missing
    );
    session
        .publish_object(&mut objects, &leaf.object, &mut entropy)
        .unwrap();
    session
        .complete_work_protection(ROOT, &mut entropy)
        .unwrap();
    let session =
        ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy).unwrap();
    let all = CanonicalSet::new(vec![branch.object.id(), leaf.object.id()]);
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&all)
            .unwrap()
            .objects()
            .len(),
        0
    );
    assert_eq!(objects.bytes.borrow().len(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_object_publication_preserves_durable_protection_without_claiming_an_index_commit() {
    let object = sealed(0x10, vec![]);
    for committed in [false, true] {
        let mut entropy = Entropy(0x60);
        let mut session =
            ResourceSession::create(TestRepository::default(), STORE, store_key(), &mut entropy)
                .unwrap();
        session
            .protect_objects(root(object.object.id()), &mut entropy)
            .unwrap();
        let mut objects = Objects::default();
        objects.fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert_eq!(
            session.publish_object(&mut objects, &object.object, &mut entropy),
            Err(IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            }))
        );
        assert_eq!(objects.bytes.borrow().len(), usize::from(committed));
        assert_eq!(
            session
                .retention()
                .unwrap()
                .object_state(object.object.id()),
            ObjectState::Missing
        );
        let mut session =
            ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy)
                .unwrap();
        assert!(
            session
                .retention()
                .unwrap()
                .is_protected(object.object.id())
        );
        objects.fault.set(Some(Fault::RecoveryBarrier));
        assert_eq!(
            session.publish_object(&mut objects, &object.object, &mut entropy),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        );
        assert_eq!(
            session
                .retention()
                .unwrap()
                .object_state(object.object.id()),
            ObjectState::Missing
        );
        assert_eq!(
            session.publish_object(&mut objects, &object.object, &mut entropy),
            Ok(object.object.id())
        );
        assert_eq!(
            session
                .retention()
                .unwrap()
                .object_state(object.object.id()),
            ObjectState::Present
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_root_and_index_transactions_recover_in_the_same_journal_as_control_and_files() {
    let object = sealed(0x10, vec![]);
    for index in [false, true] {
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
            let mut objects = Objects::default();
            if index {
                session
                    .protect_objects(root(object.object.id()), &mut entropy)
                    .unwrap();
            }
            fault.set(Some(if committed {
                Fault::AfterCommit
            } else {
                Fault::BeforeCommit
            }));
            let error = if index {
                session
                    .publish_object(&mut objects, &object.object, &mut entropy)
                    .map(|_| ())
            } else {
                session.protect_objects(root(object.object.id()), &mut entropy)
            };
            assert!(matches!(error, Err(IntentError::Repository(_))));
            assert!(matches!(
                session.retention(),
                Err(IntentError::RecoveryRequired)
            ));
            assert!(matches!(
                session.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            let recovered =
                ResourceSession::open(repository, STORE, store_key(), &mut entropy).unwrap();
            assert_eq!(
                recovered
                    .retention()
                    .unwrap()
                    .is_protected(object.object.id()),
                index || committed
            );
            assert_eq!(
                recovered
                    .retention()
                    .unwrap()
                    .object_state(object.object.id()),
                if index && committed {
                    ObjectState::Present
                } else {
                    ObjectState::Missing
                }
            );
            session.recover(&mut entropy).unwrap();
            assert!(
                session
                    .retention()
                    .unwrap()
                    .is_protected(object.object.id())
            );
            assert_eq!(
                session
                    .retention()
                    .unwrap()
                    .object_state(object.object.id()),
                if index {
                    ObjectState::Present
                } else {
                    ObjectState::Missing
                }
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_host_lock_during_uncertain_storage_is_not_undone_by_late_recovery() {
    let alice = Actor::new(10);
    let fault = Rc::new(Cell::new(None));
    let (mut session, _) = setup_repository(
        FaultRepository {
            inner: TestRepository::default(),
            fault: fault.clone(),
        },
        &[&alice],
        0xf0,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let mut entropy = Entropy(0x60);
    let object = sealed(0x10, vec![]);
    fault.set(Some(Fault::AfterCommit));
    assert_eq!(
        session.protect_objects(root(object.object.id()), &mut entropy),
        Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
    );
    session.lock().unwrap();
    session.recover(&mut entropy).unwrap();
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .authenticate(alice.subject, &alice.device),
        Err(resource_core::RuleError::Locked)
    ));
    assert!(matches!(
        session
            .kernel()
            .unwrap()
            .open_read(&caller, DOMAIN, RESOURCE),
        Err(resource_core::RuleError::Locked)
    ));
    let fresh = session.unlock(alice.subject, &alice.device).unwrap();
    assert!(
        session
            .kernel()
            .unwrap()
            .open_read(&fresh, DOMAIN, RESOURCE)
            .is_ok()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sqlite_and_file_objects_restore_protection_without_putting_plaintext_or_deks_on_disk() {
    use resource_repository::{FileObjectRepository, SqliteRepository};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let scratch = loop {
        let path = std::env::temp_dir().join(format!(
            "noosalt-object-session-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => break Scratch(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => panic!("{error}"),
        }
    };
    let database = scratch.0.join("repository.sqlite");
    let object_root = scratch.0.join("ciphertext");
    let mut entropy = Entropy(0x60);
    let mut session = ResourceSession::create(
        SqliteRepository::create(&database).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let mut objects = FileObjectRepository::create(&object_root).unwrap();
    let object = sealed(0x10, vec![]);
    session
        .protect_objects(root(object.object.id()), &mut entropy)
        .unwrap();
    session
        .publish_object(&mut objects, &object.object, &mut entropy)
        .unwrap();
    session
        .complete_work_protection(ROOT, &mut entropy)
        .unwrap();
    let mut pending = vec![scratch.0.clone()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let bytes = std::fs::read(path).unwrap();
            for private in [
                b"opaque private bytes\0\xff".as_slice(),
                object.key.expose_secret().as_slice(),
                store_key().expose_secret().as_slice(),
            ] {
                assert!(!bytes.windows(private.len()).any(|window| window == private));
            }
        }
    }
    drop(objects);
    drop(session.into_repository());
    let session = ResourceSession::open(
        SqliteRepository::open(database).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let objects = FileObjectRepository::open(object_root).unwrap();
    let id = object.object.id();
    assert_eq!(objects.read(id), Ok(Some(object.object)));
    assert_eq!(
        session.retention().unwrap().object_state(id),
        ObjectState::Present
    );
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&CanonicalSet::new(vec![id]))
            .unwrap()
            .objects()
            .len(),
        0
    );
}
