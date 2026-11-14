use std::ops::Range;

use resource_core::files::{FileVersion, OpenedResourceFact, ResourceFact, ResourceMetadata};
use resource_core::objects::{
    ManifestNode, ManifestPosition, ObjectError, seal_chunk, seal_manifest,
};
use resource_core::repository::{ObjectRepository, Repository, RepositoryError};
use resource_core::retention::{ObjectState, RetentionError};
use resource_core::{Caller, RuleError};
use resource_crypto::DomainIndexKey;
use resource_service::{
    FileContentRef, FileReadCheckpoint, FileReadStep, FileReadStream, IntentError, ResourceSession,
};
use resource_types::cipher::CipherObjectV1;
use resource_types::{CanonicalSet, FactId, ObjectId};

mod support;
use support::imports::index;
use support::objects::CountObjects;
use support::*;

#[path = "file_read/checkpoint.rs"]
mod checkpoint;
#[path = "file_read/guards.rs"]
mod guards;

struct Body {
    content: FileContentRef,
    chunks: Vec<CipherObjectV1>,
    root: CipherObjectV1,
}

fn body(parts: &[&[u8]], entropy: &mut Entropy) -> Body {
    let mut chunks = Vec::new();
    let mut descriptors = Vec::new();
    for part in parts {
        let chunk = seal_chunk(&index(), part, entropy).unwrap();
        chunks.push(chunk.object);
        descriptors.push(chunk.descriptor);
    }
    let node = if parts.is_empty() {
        ManifestNode::EmptyRoot
    } else {
        ManifestNode::Leaf(descriptors)
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, entropy).unwrap();
    Body {
        content: FileContentRef::new(root.descriptor).unwrap(),
        chunks,
        root: root.object,
    }
}

fn cache(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    body: &Body,
    entropy: &mut Entropy,
) {
    for object in std::iter::once(&body.root).chain(&body.chunks) {
        session.cache_object(objects, object, entropy).unwrap();
    }
}

fn retain(
    session: &mut ResourceSession<impl Repository>,
    author: &Actor,
    parents: Vec<FactId>,
    content: FileContentRef,
    entropy: &mut Entropy,
) -> OpenedResourceFact {
    let kernel = session.kernel().unwrap();
    let fact = seal_fact(
        kernel,
        author,
        ResourceFact {
            domain: DOMAIN,
            resource: RESOURCE,
            profile: PROFILE,
            author: author.reference(kernel),
            policy: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
            parents: CanonicalSet::new(parents),
            metadata: ResourceMetadata::File(FileVersion {
                content,
                adopted_from: None,
            }),
        },
    );
    session
        .retain_history_candidate(fact.original(), entropy)
        .unwrap();
    fact
}

fn grant_history(
    session: &mut ResourceSession<impl Repository>,
    owner: &Actor,
    manager: &resource_crypto::ManagementSigningKey,
    recipient: &Actor,
    policy: resource_types::DomainControlId,
) {
    let mut entropy = Entropy(0x90);
    let kernel = session.kernel().unwrap();
    let caller = owner.caller(kernel);
    let plan = kernel
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![recipient.subject.user]),
            resource_types::IntentNonce::from_bytes([0x90; 32]),
        )
        .unwrap();
    let grant = session
        .prepare_history_key_grant_with_stored_secret(&caller, &plan, &mut entropy)
        .unwrap();
    let record = domain_record(
        kernel,
        owner,
        manager,
        resource_core::authority::DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        vec![],
        0x90,
    );
    let id = resource_types::DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            resource_core::ControlTransition::ObserveDomain(Box::new(record)),
            &mut entropy,
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            id,
            &resource_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut entropy,
        )
        .unwrap();
}

fn selected(body: &Body) -> CanonicalSet<ObjectId> {
    CanonicalSet::new(
        std::iter::once(body.root.id())
            .chain(body.chunks.iter().map(CipherObjectV1::id))
            .collect(),
    )
}

fn drain(
    session: &ResourceSession<impl Repository>,
    objects: &CountObjects,
    caller: &Caller,
    stream: &mut FileReadStream<'_>,
) -> (Vec<u8>, Vec<ObjectId>) {
    let range = stream.range();
    let mut bytes = Vec::new();
    let mut visited = Vec::new();
    loop {
        let before = objects.reads.get();
        match session.read_file_range(objects, caller, stream).unwrap() {
            FileReadStep::Progress(id) => {
                assert_eq!(objects.reads.get(), before + 1);
                visited.push(id);
            }
            FileReadStep::Fragment(fragment) => {
                assert_eq!(objects.reads.get(), before + 1);
                assert_eq!(fragment.offset(), range.start + bytes.len() as u64);
                bytes.extend_from_slice(fragment.as_bytes());
            }
            FileReadStep::Complete => {
                assert_eq!(objects.reads.get(), before);
                assert_eq!(stream.position(), range.end);
                break;
            }
        }
    }
    (bytes, visited)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ranges_keep_exact_version_offsets_and_one_object_steps_without_persistent_read_state() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let body = body(&[b"\0a", b"\xff", b"bc"], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let expected = b"\0a\xffbc";
    let records_before = repository.records.borrow().clone();
    for range in [0..5, 1..4, 2..3, 0..0, 5..5] {
        let records = session.kernel().unwrap().retained_fact_count();
        let mut stream = session
            .open_file_range(
                &mut objects,
                &caller,
                resource_core::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                range.clone(),
            )
            .unwrap();
        assert_eq!(stream.target(), target());
        assert_eq!(stream.version(), fact.id());
        assert_eq!(stream.range(), range);
        let before = objects.reads.get();
        let recoveries = objects.recoveries;
        let (bytes, visited) = drain(&session, &objects, &caller, &mut stream);
        assert_eq!(bytes, expected[range.start as usize..range.end as usize]);
        let expected_reads = if range.is_empty() {
            0
        } else if range == (2..3) {
            2
        } else {
            4
        };
        assert_eq!(objects.reads.get() - before, expected_reads);
        assert_eq!(
            visited,
            if range.is_empty() {
                vec![]
            } else {
                vec![body.root.id()]
            }
        );
        session
            .finish_file_range(&objects, &caller, stream)
            .unwrap();
        assert_eq!(objects.recoveries, recoveries);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), records);
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            4
        );
        assert_eq!(*repository.records.borrow(), records_before);
    }
    let empty = self::body(&[], &mut entropy);
    cache(&mut session, &mut objects, &empty, &mut entropy);
    let version = retain(
        &mut session,
        &alice,
        vec![fact.id()],
        empty.content,
        &mut entropy,
    );
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version: version.id(),
                proofs: &[],
            },
            &key,
            0..0,
        )
        .unwrap();
    let reads = objects.reads.get();
    assert!(matches!(
        session.read_file_range(&objects, &caller, &mut stream),
        Ok(FileReadStep::Complete)
    ));
    session
        .finish_file_range(&objects, &caller, stream)
        .unwrap();
    assert_eq!(objects.reads.get(), reads);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ordinary_new_versions_do_not_retarget_reads_but_new_genesis_stops_before_object_io() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let original = body(&[b"original"], &mut entropy);
    cache(&mut session, &mut objects, &original, &mut entropy);
    let first = retain(
        &mut session,
        &alice,
        vec![],
        original.content.clone(),
        &mut entropy,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[],
            },
            &key,
            1..4,
        )
        .unwrap();
    assert!(matches!(
        session.read_file_range(&objects, &caller, &mut stream),
        Ok(FileReadStep::Progress(_))
    ));
    let replacement = body(&[b"replacement"], &mut entropy);
    cache(&mut session, &mut objects, &replacement, &mut entropy);
    let next = retain(
        &mut session,
        &alice,
        vec![first.id()],
        replacement.content.clone(),
        &mut entropy,
    );
    session
        .retain_history_candidate(first.original(), &mut entropy)
        .unwrap();
    assert_eq!(drain(&session, &objects, &caller, &mut stream).0, b"rig");
    assert_eq!(stream.version(), first.id());
    session
        .finish_file_range(&objects, &caller, stream)
        .unwrap();
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version: next.id(),
                proofs: &[],
            },
            &key,
            1..4,
        )
        .unwrap();
    retain(
        &mut session,
        &alice,
        vec![],
        replacement.content,
        &mut entropy,
    );
    let before = objects.reads.get();
    assert!(matches!(
        session.read_file_range(&objects, &caller, &mut stream),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    assert_eq!(objects.reads.get(), before);
    assert_eq!(
        session.finish_file_range(&objects, &caller, stream),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert!(matches!(
        session.open_file_range(
            &mut objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[]
            },
            &key,
            1..4
        ),
        Err(IntentError::Rule(RuleError::AmbiguousResource))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unselected_missing_body_is_not_fetched_and_selected_failures_retry_without_exposing_a_prefix() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let body = body(&[b"whole-authenticated-chunk", b"unselected"], &mut entropy);
    session
        .cache_object(&mut objects, &body.root, &mut entropy)
        .unwrap();
    let fact = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[],
            },
            &key,
            1..2,
        )
        .unwrap();
    assert!(matches!(
        session.read_file_range(&objects, &caller, &mut stream),
        Ok(FileReadStep::Progress(_))
    ));
    let chunk = &body.chunks[0];
    objects
        .inner
        .bytes
        .borrow_mut()
        .insert(chunk.id(), chunk.clone());
    let reads = objects.reads.get();
    assert!(
        matches!(session.read_file_range(&objects, &caller, &mut stream), Err(IntentError::Retention(RetentionError::MissingObject(id))) if id == chunk.id())
    );
    assert_eq!(objects.reads.get(), reads);
    session
        .cache_object(&mut objects, chunk, &mut entropy)
        .unwrap();
    let held = objects
        .inner
        .bytes
        .borrow_mut()
        .remove(&chunk.id())
        .unwrap();
    assert!(
        matches!(session.read_file_range(&objects, &caller, &mut stream), Err(IntentError::MissingFileObject(id)) if id == chunk.id())
    );
    assert_eq!(stream.position(), 1);
    objects.inner.bytes.borrow_mut().insert(chunk.id(), held);
    objects.read_error.set(Some(RepositoryError::Unavailable));
    assert!(matches!(
        session.read_file_range(&objects, &caller, &mut stream),
        Err(IntentError::Repository(RepositoryError::Unavailable))
    ));
    assert_eq!(stream.position(), 1);
    *objects
        .inner
        .bytes
        .borrow_mut()
        .get_mut(&chunk.id())
        .unwrap()
        .ciphertext
        .last_mut()
        .unwrap() ^= 1;
    assert!(matches!(
        session.read_file_range(&objects, &caller, &mut stream),
        Err(IntentError::Object(_))
    ));
    assert_eq!(stream.position(), 1);
    objects
        .inner
        .bytes
        .borrow_mut()
        .insert(chunk.id(), chunk.clone());
    assert_eq!(drain(&session, &objects, &caller, &mut stream).0, b"h");
    session
        .finish_file_range(&objects, &caller, stream)
        .unwrap();
    assert!(
        !objects
            .inner
            .bytes
            .borrow()
            .contains_key(&body.chunks[1].id())
    );
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[],
            },
            &key,
            0..body.content.length(),
        )
        .unwrap();
    while stream.position() < chunk.header.plaintext_length {
        let _step = session
            .read_file_range(&objects, &caller, &mut stream)
            .unwrap();
    }
    assert!(
        matches!(session.read_file_range(&objects, &caller, &mut stream), Err(IntentError::Retention(RetentionError::MissingObject(id))) if id == body.chunks[1].id())
    );
    assert_eq!(
        session.finish_file_range(&objects, &caller, stream),
        Err(IntentError::Object(ObjectError::IncompleteRead))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sqlite_and_file_objects_reopen_private_version_ranges_for_another_authorized_member() {
    use resource_core::authority::Role;
    use resource_repository::{FileObjectRepository, SqliteRepository};
    use support::durable::{Scratch, assert_no_secrets};
    use support::imports::BYTES;

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let scratch = Scratch::new("file-read");
    let database = scratch.0.join("repository.sqlite");
    let object_root = scratch.0.join("objects");
    let (mut session, manager) = setup_repository_ready(
        SqliteRepository::create(&database).unwrap(),
        &[&alice, &bob],
        0xf0,
    );
    let mut objects = FileObjectRepository::create(&object_root, STORE).unwrap();
    let mut entropy = Entropy(0x60);
    let key = index();
    let body = body(&[&BYTES[..20], &BYTES[20..]], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![fact.id()],
        1,
    );
    grant_history(&mut session, &alice, &manager, &bob, fact.body().policy);
    assert_no_secrets(
        &scratch.0,
        &[
            BYTES,
            body.content.root().key().expose_secret(),
            key.expose_secret(),
            store_key().expose_secret(),
        ],
    );
    let version = fact.id();
    drop(fact);
    drop(body);
    drop(session.into_repository());
    drop(objects);
    let mut session = ResourceSession::open(
        SqliteRepository::open(&database).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let mut objects = FileObjectRepository::open(&object_root).unwrap();
    let caller = bob.caller(session.kernel().unwrap());
    let work = session.kernel().unwrap().open_local_work(&caller).unwrap();
    assert_eq!(session.file_import_ids(&work).unwrap().count(), 0);
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            resource_core::FileReadRequest {
                target: target(),
                version,
                proofs: &[],
            },
            &key,
            19..23,
        )
        .unwrap();
    let mut bytes = Vec::new();
    let mut steps = 0;
    loop {
        match session
            .read_file_range(&objects, &caller, &mut stream)
            .unwrap()
        {
            FileReadStep::Progress(_) => steps += 1,
            FileReadStep::Fragment(fragment) => {
                assert_eq!(fragment.offset(), 19 + bytes.len() as u64);
                bytes.extend_from_slice(fragment.as_bytes());
                steps += 1;
            }
            FileReadStep::Complete => break,
        }
    }
    assert_eq!(bytes, BYTES[19..23]);
    assert_eq!(steps, 3);
    session
        .finish_file_range(&objects, &caller, stream)
        .unwrap();
    assert_no_secrets(
        &scratch.0,
        &[BYTES, key.expose_secret(), store_key().expose_secret()],
    );
}
