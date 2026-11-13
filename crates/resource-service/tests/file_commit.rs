use std::cell::Cell;
use std::rc::Rc;

use resource_core::objects::{
    ManifestNode, ManifestPosition, ObjectError, seal_chunk, seal_manifest,
};
use resource_core::repository::{ObjectRepository, Repository, RepositoryError};
use resource_core::retention::{ObjectState, RetentionError};
use resource_core::{Appointment, Caller, PreparedAdmission, RuleError, Subject};
use resource_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, DomainIndexKey, ManagementSigningKey,
};
use resource_service::{
    FileContentRef, FileIntentService, FileOperationStage, FileWriteIntent, IntentError,
    ResourceSession,
};
use resource_types::cipher::CipherObjectV1;
use resource_types::{CanonicalSet, LocalStoreId, ObjectId, OperationId};

mod support;
use support::imports::{BYTES, index};
use support::objects::TestObjects;
use support::*;

#[path = "file_commit/faults.rs"]
mod faults;
#[path = "file_commit/guards.rs"]
mod guards;

const OPERATION: OperationId = OperationId::from_bytes([0x87; 32]);

#[derive(Default)]
struct CountObjects {
    inner: TestObjects,
    reads: Cell<u64>,
    recoveries: u64,
}

impl ObjectRepository for CountObjects {
    fn store_id(&self) -> LocalStoreId {
        self.inner.store_id()
    }
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.recoveries += 1;
        self.inner.recover()
    }
    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(id)
    }
    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        self.inner.publish(object)
    }
    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.inner.remove(id)
    }
}

fn cache_body(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    index: &DomainIndexKey,
    bytes: &[u8],
    entropy: &mut Entropy,
) -> FileContentRef {
    let node = if bytes.is_empty() {
        ManifestNode::EmptyRoot
    } else {
        let chunk = seal_chunk(index, bytes, entropy).unwrap();
        session
            .cache_object(objects, &chunk.object, entropy)
            .unwrap();
        ManifestNode::Leaf(vec![chunk.descriptor])
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, entropy).unwrap();
    session
        .cache_object(objects, &root.object, entropy)
        .unwrap();
    FileContentRef::new(root.descriptor).unwrap()
}

fn plan(
    session: &mut ResourceSession<impl Repository>,
    actor: &Actor,
    content: FileContentRef,
    entropy: &mut Entropy,
) -> (FileIntentService, Caller, PreparedAdmission) {
    let caller = actor.caller(session.kernel().unwrap());
    let mut service = service();
    let request = FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        content,
    };
    service
        .submit(session, &caller, OPERATION, request, entropy)
        .unwrap();
    service
        .prepare(session, &caller, OPERATION, entropy)
        .unwrap();
    let prepared = service
        .reauthorize(session, &caller, OPERATION, &actor.device)
        .unwrap();
    (service, caller, prepared)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_body_checks_are_one_object_per_step_and_commit_the_original_metadata_transaction() {
    let alice = Actor::new(10);
    for bytes in [&b""[..], BYTES] {
        let (mut session, _) = setup(&[&alice]);
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let content = cache_body(&mut session, &mut objects, &key, bytes, &mut entropy);
        let root = content.root_id();
        let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
        let fact = prepared.fact().id();
        let mut validation = service
            .begin_file_commit(
                &mut session,
                &mut objects,
                &caller,
                OPERATION,
                prepared,
                &key,
            )
            .unwrap();
        assert_eq!(objects.reads.get(), 0);
        let recoveries = objects.recoveries;
        let expected = if bytes.is_empty() { 1 } else { 2 };
        for n in 1..=expected {
            assert!(
                service
                    .advance_file_commit(&session, &objects, &caller, &mut validation)
                    .unwrap()
                    .is_some()
            );
            assert_eq!(objects.reads.get(), n);
            assert_eq!(objects.recoveries, recoveries);
        }
        assert_eq!(
            service.advance_file_commit(&session, &objects, &caller, &mut validation),
            Ok(None)
        );
        assert_eq!(
            service.observe(&session, &caller, OPERATION).unwrap().stage,
            FileOperationStage::Planned
        );
        let status = service
            .commit_validated_file(
                &mut session,
                &mut objects,
                &caller,
                validation,
                &mut entropy,
            )
            .unwrap();
        assert_eq!(status.stage, FileOperationStage::MetadataCommitted);
        assert_eq!(status.metadata, Some(fact));
        assert_eq!(objects.reads.get(), expected);
        assert_eq!(objects.recoveries, recoveries + 1);
        assert!(session.retention().unwrap().is_protected(root));
        let session =
            ResourceSession::open(session.into_repository(), STORE, store_key(), &mut entropy)
                .unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(service.observe(&session, &caller, OPERATION), Ok(status));
        assert!(session.retention().unwrap().is_protected(root));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn physical_bytes_without_a_published_index_do_not_satisfy_the_guarded_body_barrier() {
    let alice = Actor::new(10);
    let (mut session, _) = setup(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let chunk = seal_chunk(&key, BYTES, &mut entropy).unwrap();
    let child = chunk.object.id();
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(vec![chunk.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    session
        .cache_object(&mut objects, &root.object, &mut entropy)
        .unwrap();
    objects
        .inner
        .bytes
        .borrow_mut()
        .insert(child, chunk.object.clone());
    let (service, caller, prepared) = plan(
        &mut session,
        &alice,
        FileContentRef::new(root.descriptor).unwrap(),
        &mut entropy,
    );
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    service
        .advance_file_commit(&session, &objects, &caller, &mut validation)
        .unwrap();
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Err(IntentError::Retention(RetentionError::MissingObject(child)))
    );
    assert_eq!(objects.reads.get(), 1);
    session
        .cache_object(&mut objects, &chunk.object, &mut entropy)
        .unwrap();
    assert_eq!(
        service.advance_file_commit(&session, &objects, &caller, &mut validation),
        Ok(Some(child))
    );
    service
        .commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut entropy,
        )
        .unwrap();
    assert!(session.retention().unwrap().is_protected(child));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_file_objects_and_sqlite_recover_the_exact_guarded_metadata_and_private_root() {
    use resource_core::objects::FileBodyValidation;
    use resource_repository::{FileObjectRepository, SqliteRepository};
    use support::durable::{Scratch, assert_no_secrets};

    let alice = Actor::new(10);
    let scratch = Scratch::new("file-commit");
    let database = scratch.0.join("repository.sqlite");
    let object_root = scratch.0.join("objects");
    let (mut session, _) = setup_repository(
        SqliteRepository::create(&database).unwrap(),
        &[&alice],
        0xf0,
    );
    let mut objects = FileObjectRepository::create(&object_root, STORE).unwrap();
    let mut entropy = Entropy(0x60);
    let key = index();
    let content = cache_body(&mut session, &mut objects, &key, BYTES, &mut entropy);
    let retained = content.clone();
    let (service, caller, prepared) = plan(&mut session, &alice, content, &mut entropy);
    let mut validation = service
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    while service
        .advance_file_commit(&session, &objects, &caller, &mut validation)
        .unwrap()
        .is_some()
    {}
    let status = service
        .commit_validated_file(
            &mut session,
            &mut objects,
            &caller,
            validation,
            &mut entropy,
        )
        .unwrap();
    assert_no_secrets(
        &scratch.0,
        &[
            BYTES,
            retained.root().key().expose_secret(),
            key.expose_secret(),
            store_key().expose_secret(),
        ],
    );
    drop(session.into_repository());
    drop(objects);
    let session = ResourceSession::open(
        SqliteRepository::open(&database).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let mut objects = FileObjectRepository::open(&object_root).unwrap();
    objects.recover().unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    assert_eq!(service.observe(&session, &caller, OPERATION), Ok(status));
    let read = session
        .kernel()
        .unwrap()
        .open_read(&caller, DOMAIN, RESOURCE)
        .unwrap();
    let fact = session
        .kernel()
        .unwrap()
        .read_fact(&read, status.metadata.unwrap())
        .unwrap();
    let resource_core::files::ResourceMetadata::File(version) = &fact.body.metadata else {
        unreachable!()
    };
    assert_eq!(version.content, retained);
    let mut validation =
        FileBodyValidation::new(version.content.clone().into_root(), &key).unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&objects.read(binding.object_id).unwrap().unwrap())
            .unwrap();
    }
    assert_eq!(
        validation.finish().unwrap().root().content_length(),
        BYTES.len() as u64
    );
}
