use peer_workflows::{FileContentRef, ReplicaBodyStep, ReplicaBodyStream};
use protocol_crypto::DomainIndexKey;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::replication::ReplicaBodyRequest;
use replica_kernel::objects::{
    ManifestNode, ManifestPosition, ObjectError, seal_chunk, seal_manifest,
};
use replica_kernel::repository::ObjectRepository;
use replica_kernel::retention::{ObjectState, RetentionError};

use super::file_body::{Body, body, cache, retain, selected};
use super::*;
use support::imports::index;
use support::objects::CountObjects;

#[path = "body/guards.rs"]
mod guards;

type Sender = ResourceSession<AuditedRepository>;

fn sender(alice: &Actor, bob: &Actor) -> (Sender, Audit, TestRepository, ManagementSigningKey) {
    let audit = Audit::default();
    let repository = TestRepository::default();
    let (mut sender, manager) = setup_repository_ready(
        AuditedRepository {
            inner: repository.clone(),
            audit: audit.clone(),
        },
        &[alice, bob],
        0xf0,
    );
    set_member_ready(
        &mut sender,
        alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        0x60,
    );
    (sender, audit, repository, manager)
}

fn link(sender: &Sender, alice: &Actor, bob: &Actor) -> Link {
    let kernel = sender.kernel().unwrap();
    connect(kernel, alice, kernel, bob).0
}

fn open<'a>(
    sender: &mut Sender,
    objects: &mut impl ObjectRepository,
    link: &Link,
    version: FactId,
    key: &'a DomainIndexKey,
) -> Result<ReplicaBodyStream<'a>, IntentError> {
    let view = sender
        .kernel()?
        .open_replica_view(&link.1, &link.0, target(), &[])?;
    sender.open_replica_body(
        objects,
        view,
        &link.0,
        version,
        key,
        ReplicaBodySelection::Full,
    )
}

fn drain(
    sender: &Sender,
    objects: &CountObjects,
    connection: &AuthenticatedConnection,
    stream: &mut ReplicaBodyStream<'_>,
) -> Vec<CipherObjectV1> {
    let mut output = Vec::new();
    loop {
        let reads = objects.reads.get();
        match sender
            .read_replica_body(objects, connection, stream, ReplicaBodyRequest::Next)
            .unwrap()
        {
            ReplicaBodyStep::Skipped => panic!("Next must not skip a selected context"),
            ReplicaBodyStep::Object(object) => {
                assert_eq!(objects.reads.get(), reads + 1);
                output.push(object);
            }
            ReplicaBodyStep::Complete => {
                assert_eq!(objects.reads.get(), reads);
                return output;
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ciphertext_output_pins_the_exact_version_and_never_writes_metadata_or_plaintext() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, audit, repository, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let original = body(&[b"private\0", b"\xff\x80"], &mut entropy);
    cache(&mut sender, &mut objects, &original, &mut entropy);
    let first = retain(
        &mut sender,
        &alice,
        vec![],
        original.content.clone(),
        &mut entropy,
    );
    let link = link(&sender, &alice, &bob);
    let mut stream = open(&mut sender, &mut objects, &link, first.id(), &key).unwrap();
    assert_eq!(stream.target(), target());
    assert_eq!(stream.version(), first.id());
    assert_eq!(
        sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
        Ok(ReplicaBodyStep::Object(original.root.clone()))
    );
    let replacement = body(&[b"replacement"], &mut entropy);
    cache(&mut sender, &mut objects, &replacement, &mut entropy);
    retain(
        &mut sender,
        &alice,
        vec![first.id()],
        replacement.content,
        &mut entropy,
    );
    let before = (
        audit.reads.get(),
        audit.commits.get(),
        repository.records.borrow().clone(),
    );
    let control = sender.kernel().unwrap().control_checkpoint();
    let retained = sender.kernel().unwrap().retained_fact_count();
    let recoveries = objects.recoveries;
    assert_eq!(
        drain(&sender, &objects, &link.0, &mut stream),
        original.chunks
    );
    assert_eq!(
        sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
        Ok(ReplicaBodyStep::Complete)
    );
    sender
        .finish_replica_body(&objects, &link.0, stream)
        .unwrap();
    assert_eq!(objects.recoveries, recoveries);
    assert_eq!(sender.kernel().unwrap().retained_fact_count(), retained);
    assert_eq!(sender.kernel().unwrap().control_checkpoint(), control);
    assert_eq!(
        (
            audit.reads.get(),
            audit.commits.get(),
            repository.records.borrow().clone()
        ),
        before
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn nested_repeated_contexts_are_sent_once_and_empty_files_still_authenticate_the_root() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, _, _, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let chunk = seal_chunk(&key, b"repeated", &mut entropy).unwrap();
    let repeated = zeroize::Zeroizing::new(chunk.descriptor.to_canonical_bytes());
    let child = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(
            (0..64)
                .map(|_| {
                    replica_kernel::objects::ChunkDescriptor::from_canonical_bytes(&repeated)
                        .unwrap()
                })
                .collect(),
        ),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    let repeated = zeroize::Zeroizing::new(child.descriptor.to_canonical_bytes());
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Branch(
            (0..2)
                .map(|_| {
                    replica_kernel::objects::ManifestDescriptor::from_canonical_bytes(&repeated)
                        .unwrap()
                })
                .collect(),
        ),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    let nested = Body {
        content: FileContentRef::new(root.descriptor).unwrap(),
        root: root.object,
        chunks: vec![child.object, chunk.object],
    };
    let mut parents = vec![];
    for body in [nested, body(&[], &mut entropy)] {
        cache(&mut sender, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut sender,
            &alice,
            parents,
            body.content.clone(),
            &mut entropy,
        );
        let link = link(&sender, &alice, &bob);
        let mut stream = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
        let expected: Vec<_> = std::iter::once(body.root).chain(body.chunks).collect();
        assert_eq!(drain(&sender, &objects, &link.0, &mut stream), expected);
        sender
            .finish_replica_body(&objects, &link.0, stream)
            .unwrap();
        parents = vec![fact.id()];
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_failed_and_substituted_objects_do_not_consume_a_pending_output() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, audit, repository, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let body = body(&[b"private"], &mut entropy);
    cache(&mut sender, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut sender,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let link = link(&sender, &alice, &bob);
    let mut stream = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
    let before = (
        audit.reads.get(),
        audit.commits.get(),
        repository.records.borrow().clone(),
    );
    for object in std::iter::once(&body.root).chain(&body.chunks) {
        let id = object.id();
        objects.inner.bytes.borrow_mut().remove(&id);
        assert_eq!(
            sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
            Err(IntentError::MissingFileObject(id))
        );
        objects.read_error.set(Some(RepositoryError::Unavailable));
        assert_eq!(
            sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        );
        let mut corrupt = object.clone();
        corrupt.ciphertext[0] ^= 1;
        objects.inner.bytes.borrow_mut().insert(id, corrupt);
        assert!(matches!(
            sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
            Err(IntentError::Object(_))
        ));
        objects.inner.bytes.borrow_mut().insert(id, object.clone());
        assert_eq!(
            sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
            Ok(ReplicaBodyStep::Object(object.clone()))
        );
    }
    sender
        .finish_replica_body(&objects, &link.0, stream)
        .unwrap();
    assert_eq!(
        (
            audit.reads.get(),
            audit.commits.get(),
            repository.records.borrow().clone()
        ),
        before
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn matching_object_ids_do_not_bypass_manifest_keys_or_chunk_fingerprints() {
    use protocol_crypto::ObjectKey;
    use replica_kernel::objects::{ChunkDescriptor, ManifestDescriptor};

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, _, _, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let mut parents = vec![];
    for invalid in 0..3 {
        let chunk = seal_chunk(&key, b"private", &mut entropy).unwrap();
        let descriptor = ChunkDescriptor::new(
            chunk.descriptor.binding(),
            ObjectKey::from_bytes(if invalid == 1 {
                [0xff; 32]
            } else {
                *chunk.descriptor.key().expose_secret()
            }),
            if invalid == 2 {
                key.fingerprint(b"substitution")
            } else {
                chunk.descriptor.fingerprint()
            },
        )
        .unwrap();
        let root = seal_manifest(
            DOMAIN,
            &ManifestNode::Leaf(vec![descriptor]),
            ManifestPosition::Root,
            &mut entropy,
        )
        .unwrap();
        let content = if invalid == 0 {
            FileContentRef::new(
                ManifestDescriptor::new(
                    root.descriptor.binding(),
                    ObjectKey::from_bytes([0xff; 32]),
                    root.descriptor.height(),
                    root.descriptor.content_length(),
                )
                .unwrap(),
            )
            .unwrap()
        } else {
            FileContentRef::new(root.descriptor).unwrap()
        };
        let body = Body {
            content,
            root: root.object,
            chunks: vec![chunk.object],
        };
        cache(&mut sender, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut sender,
            &alice,
            parents,
            body.content.clone(),
            &mut entropy,
        );
        let link = link(&sender, &alice, &bob);
        for selection in [
            ReplicaBodySelection::Full,
            ReplicaBodySelection::Range(1..2),
        ] {
            let incomplete = if selection == ReplicaBodySelection::Full {
                ObjectError::IncompleteValidation
            } else {
                ObjectError::IncompleteRead
            };
            let view = sender
                .kernel()
                .unwrap()
                .open_replica_view(&link.1, &link.0, target(), &[])
                .unwrap();
            let mut stream = sender
                .open_replica_body(&mut objects, view, &link.0, fact.id(), &key, selection)
                .unwrap();
            if invalid != 0 {
                assert_eq!(
                    sender.read_replica_body(
                        &objects,
                        &link.0,
                        &mut stream,
                        ReplicaBodyRequest::Next
                    ),
                    Ok(ReplicaBodyStep::Object(body.root.clone()))
                );
            }
            for _ in 0..2 {
                let result = sender.read_replica_body(
                    &objects,
                    &link.0,
                    &mut stream,
                    ReplicaBodyRequest::Next,
                );
                if invalid == 2 {
                    assert_eq!(
                        result,
                        Err(IntentError::Object(ObjectError::FingerprintMismatch))
                    );
                } else {
                    assert!(matches!(
                        result,
                        Err(IntentError::Object(ObjectError::Crypto(_)))
                    ));
                }
            }
            assert_eq!(
                sender.finish_replica_body(&objects, &link.0, stream),
                Err(IntentError::Object(incomplete))
            );
        }
        parents = vec![fact.id()];
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn file_leases_protect_the_storage_closure_and_release_on_finish_cancel_drop_or_recovery() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, _, _, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let body = body(&[b"private"], &mut entropy);
    cache(&mut sender, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut sender,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let ids = selected(&body);
    for outcome in 0..5 {
        let link = link(&sender, &alice, &bob);
        let mut stream = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
        assert_eq!(
            sender
                .retention()
                .unwrap()
                .evaluate(&ids)
                .unwrap()
                .objects()
                .len(),
            0
        );
        match outcome {
            0 => {
                drain(&sender, &objects, &link.0, &mut stream);
                sender
                    .finish_replica_body(&objects, &link.0, stream)
                    .unwrap();
            }
            1 => assert_eq!(
                sender.finish_replica_body(&objects, &link.0, stream),
                Err(IntentError::Object(ObjectError::IncompleteValidation))
            ),
            2 => sender.cancel_replica_body(stream).unwrap(),
            3 => {
                drop(stream);
                assert_eq!(
                    sender.plan_collection(&ids).unwrap().objects().len(),
                    ids.as_slice().len()
                );
            }
            _ => {
                drop(stream);
                assert_eq!(
                    sender
                        .retention()
                        .unwrap()
                        .evaluate(&ids)
                        .unwrap()
                        .objects()
                        .len(),
                    0
                );
                sender.recover(&mut entropy).unwrap();
            }
        }
        assert_eq!(
            sender
                .retention()
                .unwrap()
                .evaluate(&ids)
                .unwrap()
                .objects()
                .len(),
            ids.as_slice().len()
        );
    }
    let plan = sender.retention().unwrap().evaluate(&ids).unwrap();
    let tickets = sender.begin_collection(plan, &mut entropy).unwrap();
    assert_eq!(
        sender.retention().unwrap().object_state(body.root.id()),
        ObjectState::Deleting
    );
    let link = link(&sender, &alice, &bob);
    assert!(matches!(
        open(&mut sender, &mut objects, &link, fact.id(), &key),
        Err(IntentError::Retention(RetentionError::ObjectDeleting(_)))
    ));
    assert_eq!(tickets.len(), ids.as_slice().len());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unindexed_crash_bytes_are_not_sent_and_later_publication_joins_the_existing_lease() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, _, _, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let body = body(&[b"private"], &mut entropy);
    sender
        .cache_object(&mut objects, &body.root, &mut entropy)
        .unwrap();
    let chunk = &body.chunks[0];
    objects
        .inner
        .bytes
        .borrow_mut()
        .insert(chunk.id(), chunk.clone());
    let fact = retain(
        &mut sender,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let link = link(&sender, &alice, &bob);
    let mut stream = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
    assert_eq!(
        sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
        Ok(ReplicaBodyStep::Object(body.root.clone()))
    );
    let reads = objects.reads.get();
    assert_eq!(
        sender.read_replica_body(&objects, &link.0, &mut stream, ReplicaBodyRequest::Next),
        Err(IntentError::Retention(RetentionError::MissingObject(
            chunk.id()
        )))
    );
    assert_eq!(objects.reads.get(), reads);
    assert!(
        matches!(sender.retention().unwrap().evaluate(&selected(&body)), Err(RetentionError::IncompleteClosure(id)) if id == chunk.id())
    );
    sender
        .cache_object(&mut objects, chunk, &mut entropy)
        .unwrap();
    assert_eq!(
        sender
            .retention()
            .unwrap()
            .evaluate(&selected(&body))
            .unwrap()
            .objects()
            .len(),
        0
    );
    assert_eq!(
        drain(&sender, &objects, &link.0, &mut stream),
        vec![chunk.clone()]
    );
    sender
        .finish_replica_body(&objects, &link.0, stream)
        .unwrap();
    assert_eq!(
        sender
            .retention()
            .unwrap()
            .evaluate(&selected(&body))
            .unwrap()
            .objects()
            .len(),
        2
    );
}
