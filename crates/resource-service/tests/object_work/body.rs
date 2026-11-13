use resource_core::objects::{
    ChunkDescriptor, FileBodyValidation, ManifestBuilder, ManifestNode, ManifestPosition,
    ObjectError, open_manifest, seal_chunk, seal_manifest,
};
use resource_crypto::{CryptoError, DomainIndexKey};
use resource_service::{ChunkWorkInput, ManifestWorkInput};
use resource_types::codec::WireValue;
use zeroize::Zeroizing;

use super::*;

const MANIFEST: ObjectWorkId = ObjectWorkId::from_bytes([0x82; 32]);

fn index() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x31; 32])
}

fn copy_private<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

fn same_private<T: WireValue>(left: &T, right: &T) {
    // Do not include secret descriptors in assertion failure output.
    assert!(
        Zeroizing::new(left.to_canonical_bytes()) == Zeroizing::new(right.to_canonical_bytes())
    );
}

fn leaf(chunk: &ChunkDescriptor, count: usize) -> ManifestNode {
    ManifestNode::Leaf((0..count).map(|_| copy_private(chunk)).collect())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn chunk_work_preserves_private_context_and_cannot_be_reinterpreted_or_read_by_address() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, _) = setup(&[&alice, &bob]);
    let mut objects = TestObjects::default();
    let owner = handle(&session, &alice);
    let other = handle(&session, &bob);
    let key = index();
    let request = ChunkWorkInput {
        target: target(),
        base: Some(FileVersionId::from_fact_id(FactId::from_object_id(
            ObjectId::from_bytes([0x80; 32]),
        ))),
        index: &key,
        plaintext: BYTES,
    };
    assert!(matches!(
        session.stage_chunk_work(&mut objects, &owner, WORK, &request, &mut NoEntropy),
        Err(IntentError::Object(ObjectError::Crypto(
            CryptoError::EntropyUnavailable
        )))
    ));
    assert_eq!(session.object_work_ids(&owner).unwrap().count(), 0);
    let original = session
        .stage_chunk_work(&mut objects, &owner, WORK, &request, &mut Entropy(0x60))
        .unwrap();
    assert_eq!(original.status.base, request.base);
    assert_eq!(objects.publications.get(), 0);

    let wrong_key = DomainIndexKey::from_bytes(DOMAIN, [0x32; 32]);
    let foreign_key =
        DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0xff; 32]), [0x31; 32]);
    for published in [false, true] {
        if published {
            session
                .publish_object_work(&mut objects, &owner, WORK, &mut Entropy(0x70))
                .unwrap();
        }
        let retry = session
            .stage_chunk_work(&mut objects, &owner, WORK, &request, &mut NoEntropy)
            .unwrap();
        same_private(&retry.descriptor, &original.descriptor);
        assert_eq!(retry.status.phase == ObjectWorkPhase::Published, published);
        let recovered = session
            .read_chunk_work(&mut objects, &owner, WORK, &key)
            .unwrap();
        same_private(&recovered.descriptor, &original.descriptor);
        assert!(matches!(
            session.read_chunk_work(&mut objects, &owner, WORK, &wrong_key),
            Err(IntentError::Object(ObjectError::FingerprintMismatch))
        ));
        assert!(matches!(
            session.read_chunk_work(&mut objects, &owner, WORK, &foreign_key),
            Err(IntentError::Object(ObjectError::WrongDomain))
        ));
        for changed in [
            ChunkWorkInput {
                index: &wrong_key,
                ..request
            },
            ChunkWorkInput {
                plaintext: b"different bytes",
                ..request
            },
            ChunkWorkInput {
                base: None,
                ..request
            },
            ChunkWorkInput {
                target: ResourceRef {
                    resource: ResourceId::from_bytes([1; 32]),
                    ..target()
                },
                ..request
            },
        ] {
            assert!(matches!(
                session.stage_chunk_work(&mut objects, &owner, WORK, &changed, &mut NoEntropy),
                Err(IntentError::ObjectWorkConflict)
            ));
        }
        let raw = ObjectWorkInput {
            base: request.base,
            ..input(BYTES)
        };
        assert_eq!(
            session.stage_object_work(&mut objects, &owner, WORK, &raw, &mut NoEntropy),
            Err(IntentError::ObjectWorkConflict)
        );
    }
    assert!(matches!(
        session.read_chunk_work(&mut objects, &other, WORK, &key),
        Err(IntentError::UnknownObjectWork)
    ));
    assert!(matches!(
        session.read_manifest_work(&mut objects, &owner, WORK),
        Err(IntentError::InvalidObjectWork)
    ));
    session
        .stage_object_work(
            &mut objects,
            &owner,
            MANIFEST,
            &input(BYTES),
            &mut Entropy(0x80),
        )
        .unwrap();
    assert!(matches!(
        session.stage_chunk_work(
            &mut objects,
            &owner,
            MANIFEST,
            &ChunkWorkInput {
                base: None,
                ..request
            },
            &mut NoEntropy
        ),
        Err(IntentError::ObjectWorkConflict)
    ));
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    assert!(matches!(
        session.read_chunk_work(&mut objects, &owner, WORK, &key),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let owner = handle(&session, &alice);
    same_private(
        &session
            .stage_chunk_work(&mut objects, &owner, WORK, &request, &mut NoEntropy)
            .unwrap()
            .descriptor,
        &original.descriptor,
    );
    objects.bytes.borrow_mut().remove(&original.status.object);
    assert!(matches!(
        session.read_chunk_work(&mut objects, &owner, WORK, &key),
        Err(IntentError::MissingWorkObject)
    ));
    session.lock().unwrap();
    assert!(matches!(
        session.read_chunk_work(&mut objects, &owner, WORK, &key),
        Err(IntentError::Rule(RuleError::Locked))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn manifest_work_binds_shape_role_and_exact_private_children_before_advancing() {
    let alice = Actor::new(10);
    let (mut session, _) = setup(&[&alice]);
    let mut objects = TestObjects::default();
    let owner = handle(&session, &alice);
    let chunk = seal_chunk(&index(), BYTES, &mut Entropy(0x40)).unwrap();
    let node = leaf(&chunk.descriptor, 64);
    let request = ManifestWorkInput {
        target: target(),
        base: None,
        node: &node,
        position: ManifestPosition::Child,
    };
    for (node, position, error) in [
        (
            ManifestNode::EmptyRoot,
            ManifestPosition::Child,
            ObjectError::InvalidManifest,
        ),
        (
            leaf(&chunk.descriptor, 63),
            ManifestPosition::Child,
            ObjectError::InvalidOccupancy,
        ),
        (
            leaf(&chunk.descriptor, 129),
            ManifestPosition::Root,
            ObjectError::InvalidOccupancy,
        ),
    ] {
        assert!(matches!(
            session.stage_manifest_work(
                &mut objects, &owner, MANIFEST,
                &ManifestWorkInput { node: &node, position, ..request }, &mut NoEntropy,
            ),
            Err(IntentError::Object(actual)) if actual == error
        ));
    }
    assert_eq!(session.object_work_ids(&owner).unwrap().count(), 0);
    let original = session
        .stage_manifest_work(&mut objects, &owner, MANIFEST, &request, &mut Entropy(0x60))
        .unwrap();
    assert_eq!(original.sealed.descriptor.height(), 0);
    assert_eq!(
        original.sealed.descriptor.content_length(),
        64 * BYTES.len() as u64
    );
    assert_eq!(
        original.sealed.object.header.storage_children.as_slice(),
        &[chunk.object.id()]
    );
    let changed_node = leaf(&chunk.descriptor, 65);
    for changed in [
        ManifestWorkInput {
            position: ManifestPosition::Root,
            ..request
        },
        ManifestWorkInput {
            node: &changed_node,
            ..request
        },
    ] {
        assert!(matches!(
            session.stage_manifest_work(&mut objects, &owner, MANIFEST, &changed, &mut NoEntropy),
            Err(IntentError::ObjectWorkConflict)
        ));
    }
    session
        .publish_object_work(&mut objects, &owner, MANIFEST, &mut Entropy(0x70))
        .unwrap();
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let owner = handle(&session, &alice);
    let retry = session
        .stage_manifest_work(&mut objects, &owner, MANIFEST, &request, &mut NoEntropy)
        .unwrap();
    assert_eq!(retry.status.phase, ObjectWorkPhase::Published);
    assert_eq!(retry.sealed.object, original.sealed.object);
    same_private(&retry.sealed.descriptor, &original.sealed.descriptor);
    let recovered = session
        .read_manifest_work(&mut objects, &owner, MANIFEST)
        .unwrap();
    same_private(&recovered.sealed.descriptor, &original.sealed.descriptor);
    same_private(
        open_manifest(
            &recovered.sealed.object,
            &recovered.sealed.descriptor,
            request.position,
        )
        .unwrap()
        .node(),
        &node,
    );
    let empty = session
        .stage_manifest_work(
            &mut objects,
            &owner,
            WORK,
            &ManifestWorkInput {
                node: &ManifestNode::EmptyRoot,
                position: ManifestPosition::Root,
                ..request
            },
            &mut Entropy(0xa0),
        )
        .unwrap();
    assert_eq!(empty.sealed.descriptor.content_length(), 0);
    assert!(
        empty
            .sealed
            .object
            .header
            .storage_children
            .as_slice()
            .is_empty()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn manifest_context_survives_uncertain_stage_and_compaction_without_rekeying() {
    let alice = Actor::new(10);
    let chunk = seal_chunk(&index(), BYTES, &mut Entropy(0x40)).unwrap();
    let node = leaf(&chunk.descriptor, 64);
    let request = ManifestWorkInput {
        target: target(),
        base: None,
        node: &node,
        position: ManifestPosition::Child,
    };
    let expected = seal_manifest(DOMAIN, &node, request.position, &mut Entropy(0x60)).unwrap();
    for seam in [0, 2] {
        for committed in [false, true] {
            let repository = TestRepository::default();
            let fault = Rc::new(Cell::new(None));
            let (mut session, _) = setup_repository(
                FaultAtRepository {
                    inner: repository.clone(),
                    remaining: fault.clone(),
                },
                &[&alice],
                0xf0,
            );
            let mut objects = TestObjects::default();
            let owner = handle(&session, &alice);
            if seam == 0 {
                fault.set(Some((1, committed)));
            }
            let staged = session.stage_manifest_work(
                &mut objects,
                &owner,
                MANIFEST,
                &request,
                &mut Entropy(0x60),
            );
            if seam == 0 {
                assert!(matches!(
                    staged,
                    Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
                ));
            } else {
                staged.unwrap();
                fault.set(Some((seam, committed)));
                assert!(matches!(
                    session.publish_object_work(&mut objects, &owner, MANIFEST, &mut Entropy(0x70)),
                    Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
                ));
            }
            assert!(matches!(
                session.read_manifest_work(&mut objects, &owner, MANIFEST),
                Err(IntentError::RecoveryRequired)
            ));
            let reopened =
                ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
            let fresh = handle(&reopened, &alice);
            if seam == 0 && !committed {
                assert_eq!(reopened.object_work_ids(&fresh).unwrap().count(), 0);
            } else {
                let recovered = reopened
                    .read_manifest_work(&mut objects, &fresh, MANIFEST)
                    .unwrap();
                same_private(&recovered.sealed.descriptor, &expected.descriptor);
                assert_eq!(recovered.sealed.object, expected.object);
            }
            session.recover(&mut Entropy(0xa0)).unwrap();
            assert!(matches!(
                session.read_manifest_work(&mut objects, &owner, MANIFEST),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
            let owner = handle(&session, &alice);
            let retry = session
                .stage_manifest_work(&mut objects, &owner, MANIFEST, &request, &mut NoEntropy)
                .unwrap();
            same_private(&retry.sealed.descriptor, &expected.descriptor);
            session
                .advance_object_work(&mut objects, &owner, &mut Entropy(0xb0))
                .unwrap();
            let recovered = session
                .read_manifest_work(&mut objects, &owner, MANIFEST)
                .unwrap();
            assert_eq!(recovered.status.phase, ObjectWorkPhase::Published);
            same_private(&recovered.sealed.descriptor, &expected.descriptor);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn builder_accepts_recovered_typed_nodes_and_validates_the_actual_published_closure() {
    let alice = Actor::new(10);
    let (mut session, _) = setup(&[&alice]);
    let mut objects = TestObjects::default();
    let owner = handle(&session, &alice);
    let key = index();
    let chunk = session
        .stage_chunk_work(
            &mut objects,
            &owner,
            WORK,
            &ChunkWorkInput {
                target: target(),
                base: None,
                index: &key,
                plaintext: BYTES,
            },
            &mut Entropy(0x40),
        )
        .unwrap();
    session
        .publish_object_work(&mut objects, &owner, WORK, &mut Entropy(0x50))
        .unwrap();
    let repository = session.into_repository();
    let mut builder = ManifestBuilder::new(DOMAIN);
    let mut next = 0_u8;
    let mut entropy = Entropy(0x60);
    for count in 0..=193 {
        if count == 193 {
            builder.finish_input();
        } else {
            builder.push_chunk(copy_private(&chunk.descriptor)).unwrap();
        }
        while let Some(pending) = builder.pending_manifest() {
            // Restart between persistence and acceptance. Only node pieces,
            // not this in-memory builder's input cursor, are recoverable here.
            let mut session =
                ResourceSession::open(repository.clone(), STORE, store_key(), &mut entropy)
                    .unwrap();
            let owner = handle(&session, &alice);
            let id = ObjectWorkId::from_bytes([next; 32]);
            let staged = session
                .stage_manifest_work(
                    &mut objects,
                    &owner,
                    id,
                    &ManifestWorkInput {
                        target: target(),
                        base: None,
                        node: pending.node(),
                        position: pending.position(),
                    },
                    &mut entropy,
                )
                .unwrap();
            session
                .publish_object_work(&mut objects, &owner, id, &mut entropy)
                .unwrap();
            drop(session);
            let session =
                ResourceSession::open(repository.clone(), STORE, store_key(), &mut entropy)
                    .unwrap();
            let owner = handle(&session, &alice);
            let recovered = session
                .read_manifest_work(&mut objects, &owner, id)
                .unwrap();
            same_private(&staged.sealed.descriptor, &recovered.sealed.descriptor);
            builder.accept_manifest(recovered.sealed).unwrap();
            next += 1;
        }
    }
    assert_eq!(next, 3);
    let root = builder.into_root().unwrap();
    assert_eq!(root.height(), 1);
    assert_eq!(root.content_length(), 193 * BYTES.len() as u64);
    let mut validation = FileBodyValidation::new(root, &key).unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&objects.read(binding.object_id).unwrap().unwrap())
            .unwrap();
    }
    let proof = validation.finish().unwrap();
    assert_eq!(proof.validated_contexts(), 4);
    assert_eq!(objects.bytes.borrow().len(), 4);
}
