use std::collections::BTreeMap;

use protocol_crypto::{
    CryptoError, DomainIndexKey, EntropySource, EntropyUnavailable, ObjectBinding, ObjectKey,
    seal_object,
};
use protocol_types::cipher::{CipherKind, CipherObjectV1};
use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::{AccessDomainId, CanonicalSet, ObjectId};
use replica_kernel::objects::*;
use zeroize::Zeroizing;

const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0x22; 32]);

#[path = "objects/closure.rs"]
mod closure;

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

fn index() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x30; 32])
}

fn copy_private<T: WireValue>(value: &T) -> T {
    let bytes = Zeroizing::new(value.to_canonical_bytes());
    T::from_canonical_bytes(&bytes).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resumable_body_work_preserves_expected_objects_but_cannot_deserialize_a_body_proof() {
    let key = index();
    let mut entropy = Entropy(0x40);
    for bytes in [&b""[..], &b"\0\xffbinary"[..]] {
        let mut objects = BTreeMap::new();
        let node = if bytes.is_empty() {
            ManifestNode::EmptyRoot
        } else {
            let chunk = seal_chunk(&key, bytes, &mut entropy).unwrap();
            objects.insert(chunk.object.id(), chunk.object);
            ManifestNode::Leaf(vec![copy_private(&chunk.descriptor), chunk.descriptor])
        };
        let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, &mut entropy).unwrap();
        objects.insert(root.object.id(), root.object);
        let state = FileBodyValidation::new(root.descriptor, &key)
            .unwrap()
            .into_checkpoint();
        let mut work = FileBodyTraversal::resume(copy_private(&state), &key).unwrap();
        let mut count = 0;
        while let Some(request) = work.next_object() {
            let state = work.into_checkpoint();
            let encoded = Zeroizing::new(state.to_canonical_bytes());
            work = FileBodyTraversal::resume(copy_private(&state), &key).unwrap();
            assert_eq!(work.next_object(), Some(request));
            let object = objects.remove(&request.object_id).unwrap();
            let mut corrupt = object.clone();
            corrupt.ciphertext[0] ^= 1;
            assert!(work.supply(&corrupt).is_err());
            assert_eq!(
                *Zeroizing::new(work.checkpoint().to_canonical_bytes()),
                *encoded
            );
            work.supply(&object).unwrap();
            // Previously checked bodies are deliberately no longer available
            // to this pure walker. Completion is only a progress claim.
            work = FileBodyTraversal::resume(copy_private(work.checkpoint()), &key).unwrap();
            count += 1;
        }
        let complete = work.finish().unwrap();
        assert_eq!(complete.validated_contexts(), count);
        assert_eq!(count, if bytes.is_empty() { 1 } else { 2 });
        assert!(objects.is_empty());
        let mut restored = FileBodyTraversal::resume(copy_private(&complete), &key).unwrap();
        assert!(restored.next_object().is_none());
        assert_eq!(
            restored.supply(&seal_chunk(&key, b"late", &mut entropy).unwrap().object),
            Err(ObjectError::ValidationComplete)
        );
    }
}

fn binding(object: &CipherObjectV1) -> ObjectBinding {
    ObjectBinding {
        object_id: object.id(),
        domain_id: object.header.domain_id,
        kind: object.header.kind,
        plaintext_length: object.header.plaintext_length,
    }
}

fn claimed_chunk(length: u64) -> ChunkDescriptor {
    ChunkDescriptor::new(
        ObjectBinding {
            object_id: ObjectId::from_bytes([0x11; 32]),
            domain_id: DOMAIN,
            kind: CipherKind::DataChunk,
            plaintext_length: length,
        },
        ObjectKey::from_bytes([0x33; 32]),
        index().fingerprint(b"x"),
    )
    .unwrap()
}

fn claimed_manifest(height: u64, length: u64) -> ManifestDescriptor {
    ManifestDescriptor::new(
        ObjectBinding {
            object_id: ObjectId::from_bytes([0x11; 32]),
            domain_id: DOMAIN,
            kind: CipherKind::ManifestBranch,
            plaintext_length: 3,
        },
        ObjectKey::from_bytes([0x33; 32]),
        height,
        length,
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_empty_roots_and_opaque_bytes_require_a_complete_verified_closure() {
    let index = index();
    let mut entropy = Entropy(0x40);
    let empty = seal_manifest(
        DOMAIN,
        &ManifestNode::EmptyRoot,
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(empty.descriptor.height(), 0);
    assert_eq!(empty.descriptor.content_length(), 0);
    assert!(empty.object.header.storage_children.as_slice().is_empty());
    assert!(matches!(
        open_manifest(&empty.object, &empty.descriptor, ManifestPosition::Child),
        Err(ObjectError::InvalidManifest)
    ));
    assert!(matches!(
        FileBodyValidation::new(copy_private(&empty.descriptor), &index)
            .unwrap()
            .finish(),
        Err(ObjectError::IncompleteValidation)
    ));
    let mut validation = FileBodyValidation::new(empty.descriptor, &index).unwrap();
    assert_eq!(
        validation.next_object().unwrap().object_id,
        empty.object.id()
    );
    validation.supply(&empty.object).unwrap();
    assert_eq!(
        validation.supply(&empty.object),
        Err(ObjectError::ValidationComplete)
    );
    let proof = validation.finish().unwrap();
    assert_eq!(proof.root().content_length(), 0);
    assert_eq!(proof.validated_contexts(), 1);

    let bytes: Vec<_> = (0..=u8::MAX).collect();
    let chunk = seal_chunk(&index, &bytes, &mut entropy).unwrap();
    assert_eq!(
        open_chunk(&chunk.object, &chunk.descriptor, &index)
            .unwrap()
            .as_bytes(),
        bytes
    );
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(vec![chunk.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(root.descriptor.content_length(), 256);
    assert_ne!(root.descriptor.binding().plaintext_length, 256);
    let mut validation = FileBodyValidation::new(root.descriptor, &index).unwrap();
    validation.supply(&root.object).unwrap();
    assert_eq!(
        validation.next_object().unwrap().object_id,
        chunk.object.id()
    );
    assert_eq!(
        validation.supply(&root.object),
        Err(ObjectError::Crypto(CryptoError::ObjectMismatch))
    );
    validation.supply(&chunk.object).unwrap();
    let proof = validation.finish().unwrap();
    assert_eq!(proof.root().content_length(), 256);
    assert_eq!(proof.validated_contexts(), 2);
    assert!(matches!(
        seal_chunk(&index, &[], &mut entropy),
        Err(ObjectError::InvalidDescriptor)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn node_occupancy_uniform_height_domain_and_length_arithmetic_are_enforced() {
    let mut entropy = Entropy(0x40);
    for count in [
        1,
        MIN_MANIFEST_ENTRIES - 1,
        MIN_MANIFEST_ENTRIES,
        MAX_MANIFEST_ENTRIES,
        MAX_MANIFEST_ENTRIES + 1,
    ] {
        let leaf = ManifestNode::Leaf((0..count).map(|_| claimed_chunk(1)).collect());
        assert_eq!(
            seal_manifest(DOMAIN, &leaf, ManifestPosition::Root, &mut entropy).is_ok(),
            count <= MAX_MANIFEST_ENTRIES
        );
        assert_eq!(
            seal_manifest(DOMAIN, &leaf, ManifestPosition::Child, &mut entropy).is_ok(),
            (MIN_MANIFEST_ENTRIES..=MAX_MANIFEST_ENTRIES).contains(&count)
        );
    }
    for count in [
        0,
        1,
        2,
        MIN_MANIFEST_ENTRIES - 1,
        MIN_MANIFEST_ENTRIES,
        MAX_MANIFEST_ENTRIES,
        MAX_MANIFEST_ENTRIES + 1,
    ] {
        let branch = ManifestNode::Branch(
            (0..count)
                .map(|_| claimed_manifest(0, MIN_MANIFEST_ENTRIES as u64))
                .collect(),
        );
        assert_eq!(
            seal_manifest(DOMAIN, &branch, ManifestPosition::Root, &mut entropy).is_ok(),
            (2..=MAX_MANIFEST_ENTRIES).contains(&count)
        );
        assert_eq!(
            seal_manifest(DOMAIN, &branch, ManifestPosition::Child, &mut entropy).is_ok(),
            (MIN_MANIFEST_ENTRIES..=MAX_MANIFEST_ENTRIES).contains(&count)
        );
    }
    for (children, expected) in [
        (
            vec![
                claimed_manifest(0, u64::MAX),
                claimed_manifest(0, MIN_MANIFEST_ENTRIES as u64),
            ],
            ObjectError::LengthOverflow,
        ),
        (
            vec![claimed_manifest(u64::MAX, 1), claimed_manifest(u64::MAX, 1)],
            ObjectError::HeightOverflow,
        ),
        (
            vec![
                claimed_manifest(0, MIN_MANIFEST_ENTRIES as u64),
                claimed_manifest(1, MIN_MANIFEST_ENTRIES as u64),
            ],
            ObjectError::InvalidManifest,
        ),
        (
            vec![
                claimed_manifest(0, MIN_MANIFEST_ENTRIES as u64),
                claimed_manifest(0, 0),
            ],
            ObjectError::InvalidManifest,
        ),
    ] {
        assert!(
            matches!(seal_manifest(DOMAIN, &ManifestNode::Branch(children), ManifestPosition::Root, &mut entropy), Err(actual) if actual == expected)
        );
    }
    let other_domain = AccessDomainId::from_bytes([0x23; 32]);
    let wrong = seal_chunk(
        &DomainIndexKey::from_bytes(other_domain, [0x30; 32]),
        b"x",
        &mut entropy,
    )
    .unwrap();
    assert!(matches!(
        open_chunk(&wrong.object, &wrong.descriptor, &index()),
        Err(ObjectError::WrongDomain)
    ));
    assert!(matches!(
        seal_manifest(
            DOMAIN,
            &ManifestNode::Leaf(vec![wrong.descriptor]),
            ManifestPosition::Root,
            &mut entropy
        ),
        Err(ObjectError::WrongDomain)
    ));
    for length in [0, MAX_CHUNK_BYTES + 1, u64::MAX] {
        assert!(matches!(
            ChunkDescriptor::new(
                ObjectBinding {
                    plaintext_length: length,
                    ..claimed_chunk(1).binding()
                },
                ObjectKey::from_bytes([0; 32]),
                index().fingerprint(b"x")
            ),
            Err(ObjectError::InvalidDescriptor)
        ));
    }
    for (height, length) in [(u64::MAX, 1), (1, 127), (10, 1_u64 << 60)] {
        assert!(matches!(
            FileBodyValidation::new(claimed_manifest(height, length), &index()),
            Err(ObjectError::InvalidDescriptor)
        ));
    }
    let largest = ManifestNode::Leaf(
        (0..MAX_MANIFEST_ENTRIES)
            .map(|_| claimed_chunk(MAX_CHUNK_BYTES))
            .collect(),
    );
    assert_eq!(
        largest.to_canonical_bytes().len(),
        MAX_MANIFEST_PLAINTEXT_BYTES
    );
    assert!(seal_manifest(DOMAIN, &largest, ManifestPosition::Child, &mut entropy).is_ok());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_ciphertext_is_not_proof_of_a_valid_private_manifest_or_storage_graph() {
    let mut entropy = Entropy(0x40);
    let leaf = ManifestNode::Leaf(vec![claimed_chunk(1)]);
    let bytes = Zeroizing::new(leaf.to_canonical_bytes());
    for children in [
        CanonicalSet::new(vec![]),
        CanonicalSet::new(vec![
            ObjectId::from_bytes([0x11; 32]),
            ObjectId::from_bytes([0x12; 32]),
        ]),
    ] {
        let sealed = seal_object(
            DOMAIN,
            CipherKind::ManifestBranch,
            children,
            &bytes,
            &mut entropy,
        )
        .unwrap();
        let descriptor =
            ManifestDescriptor::new(binding(&sealed.object), sealed.key, 0, 1).unwrap();
        assert!(matches!(
            open_manifest(&sealed.object, &descriptor, ManifestPosition::Root),
            Err(ObjectError::ChildrenMismatch)
        ));
    }
    let root = seal_manifest(DOMAIN, &leaf, ManifestPosition::Root, &mut entropy).unwrap();
    for (height, length) in [(1, 1), (0, 2)] {
        let wrong = ManifestDescriptor::new(
            root.descriptor.binding(),
            ObjectKey::from_bytes(*root.descriptor.key().expose_secret()),
            height,
            length,
        )
        .unwrap();
        assert!(matches!(
            open_manifest(&root.object, &wrong, ManifestPosition::Root),
            Err(ObjectError::InvalidDescriptor)
        ));
    }
    let junk = seal_object(
        DOMAIN,
        CipherKind::ManifestBranch,
        CanonicalSet::new(vec![]),
        b"not a manifest",
        &mut entropy,
    )
    .unwrap();
    let descriptor = ManifestDescriptor::new(binding(&junk.object), junk.key, 0, 0).unwrap();
    assert!(matches!(
        open_manifest(&junk.object, &descriptor, ManifestPosition::Root),
        Err(ObjectError::Decode(_))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn strict_manifest_encoding_has_fixed_empty_leaf_and_branch_vectors_and_no_unbounded_counts() {
    let leaf_bytes = hex::decode(concat!(
        "8301018186015820",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "5820",
        "2222222222222222222222222222222222222222222222222222222222222222",
        "055820",
        "3333333333333333333333333333333333333333333333333333333333333333",
        "5820",
        "4444444444444444444444444444444444444444444444444444444444444444"
    ))
    .unwrap();
    let descriptor_bytes = hex::decode(concat!(
        "87015820",
        "1111111111111111111111111111111111111111111111111111111111111111",
        "5820",
        "2222222222222222222222222222222222222222222222222222222222222222",
        "035820",
        "3333333333333333333333333333333333333333333333333333333333333333",
        "0005"
    ))
    .unwrap();
    let mut branch_bytes = vec![0x83, 1, 2, 0x82];
    branch_bytes.extend_from_slice(&descriptor_bytes);
    branch_bytes.extend_from_slice(&descriptor_bytes);
    for bytes in [vec![0x82, 1, 0], leaf_bytes, branch_bytes] {
        let node = ManifestNode::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(node.to_canonical_bytes(), bytes);
        for prefix in 0..bytes.len() {
            assert!(ManifestNode::from_canonical_bytes(&bytes[..prefix]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(matches!(
            ManifestNode::from_canonical_bytes(&trailing),
            Err(DecodeError::TrailingData)
        ));
        let mut version = bytes;
        version[1] = 2;
        assert!(matches!(
            ManifestNode::from_canonical_bytes(&version),
            Err(DecodeError::UnsupportedProfile)
        ));
    }
    let descriptor = ManifestDescriptor::from_canonical_bytes(&descriptor_bytes).unwrap();
    assert_eq!(descriptor.to_canonical_bytes(), descriptor_bytes);
    for kind in [1, 2] {
        let mut encoder = Encoder::default();
        encoder.array(3);
        encoder.unsigned(1);
        encoder.unsigned(kind);
        encoder.array(u64::MAX);
        assert!(matches!(
            ManifestNode::decode(&mut Decoder::new(&encoder.into_bytes())),
            Err(DecodeError::InvalidValue)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn repeated_hashes_cannot_hide_a_different_dek_or_private_fingerprint() {
    let index = index();
    let mut entropy = Entropy(0x40);
    let chunk = seal_chunk(&index, b"abc", &mut entropy).unwrap();
    for fault in 0..3 {
        let second = ChunkDescriptor::new(
            chunk.descriptor.binding(),
            ObjectKey::from_bytes(if fault == 1 {
                [0xff; 32]
            } else {
                *chunk.descriptor.key().expose_secret()
            }),
            if fault == 2 {
                index.fingerprint(b"bad")
            } else {
                chunk.descriptor.fingerprint()
            },
        )
        .unwrap();
        let node = ManifestNode::Leaf(vec![copy_private(&chunk.descriptor), second]);
        let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, &mut entropy).unwrap();
        assert_eq!(
            root.object.header.storage_children.as_slice(),
            &[chunk.object.id()]
        );
        assert_eq!(root.descriptor.content_length(), 6);
        let mut validation = FileBodyValidation::new(root.descriptor, &index).unwrap();
        validation.supply(&root.object).unwrap();
        validation.supply(&chunk.object).unwrap();
        if fault == 0 {
            assert!(validation.next_object().is_none());
            assert_eq!(validation.finish().unwrap().validated_contexts(), 2);
        } else {
            assert_eq!(
                validation.next_object().unwrap().object_id,
                chunk.object.id()
            );
            assert_eq!(
                validation.supply(&chunk.object),
                Err(if fault == 1 {
                    ObjectError::Crypto(CryptoError::AuthenticationFailed)
                } else {
                    ObjectError::FingerprintMismatch
                })
            );
            assert!(matches!(
                validation.finish(),
                Err(ObjectError::IncompleteValidation)
            ));
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn reused_manifest_hash_does_not_hide_a_different_subtree_claim() {
    let index = index();
    let mut entropy = Entropy(0x40);
    let chunk = seal_chunk(&index, b"x", &mut entropy).unwrap();
    let node = ManifestNode::Leaf(
        (0..MIN_MANIFEST_ENTRIES)
            .map(|_| copy_private(&chunk.descriptor))
            .collect(),
    );
    let leaf = seal_manifest(DOMAIN, &node, ManifestPosition::Child, &mut entropy).unwrap();
    let wrong = ManifestDescriptor::new(
        leaf.descriptor.binding(),
        ObjectKey::from_bytes(*leaf.descriptor.key().expose_secret()),
        0,
        leaf.descriptor.content_length() + 1,
    )
    .unwrap();
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Branch(vec![copy_private(&leaf.descriptor), wrong]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    let mut validation = FileBodyValidation::new(root.descriptor, &index).unwrap();
    validation.supply(&root.object).unwrap();
    validation.supply(&leaf.object).unwrap();
    validation.supply(&chunk.object).unwrap();
    assert_eq!(
        validation.next_object().unwrap().object_id,
        leaf.object.id()
    );
    assert_eq!(
        validation.supply(&leaf.object),
        Err(ObjectError::InvalidDescriptor)
    );
    assert!(matches!(
        validation.finish(),
        Err(ObjectError::IncompleteValidation)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn enormous_logical_files_validate_shared_subtrees_once_without_materializing_the_body() {
    let index = index();
    let mut entropy = Entropy(0x40);
    let mut objects = BTreeMap::new();
    let chunk = seal_chunk(&index, b"x", &mut entropy).unwrap();
    objects.insert(chunk.object.id(), chunk.object);
    let leaf = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(
            (0..MIN_MANIFEST_ENTRIES)
                .map(|_| copy_private(&chunk.descriptor))
                .collect(),
        ),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    objects.insert(leaf.object.id(), leaf.object);
    let mut descriptor = leaf.descriptor;
    for _ in 0..9 {
        let branch = ManifestNode::Branch(
            (0..MIN_MANIFEST_ENTRIES)
                .map(|_| copy_private(&descriptor))
                .collect(),
        );
        let sealed = seal_manifest(DOMAIN, &branch, ManifestPosition::Child, &mut entropy).unwrap();
        objects.insert(sealed.object.id(), sealed.object);
        descriptor = sealed.descriptor;
    }
    let overflow = ManifestNode::Branch(
        (0..MIN_MANIFEST_ENTRIES)
            .map(|_| copy_private(&descriptor))
            .collect(),
    );
    assert!(matches!(
        seal_manifest(DOMAIN, &overflow, ManifestPosition::Child, &mut entropy),
        Err(ObjectError::LengthOverflow)
    ));
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Branch(vec![copy_private(&descriptor), descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(root.descriptor.content_length(), 1_u64 << 61);
    objects.insert(root.object.id(), root.object);
    let mut validation = FileBodyClosureValidation::new(root.descriptor, &index).unwrap();
    let mut supplied = 0;
    while let Some(expected) = validation.next_object() {
        validation.supply(&objects[&expected.object_id]).unwrap();
        supplied += 1;
    }
    let closure = validation.finish().unwrap();
    assert_eq!(
        closure.objects().as_slice(),
        objects.keys().copied().collect::<Vec<_>>()
    );
    let proof = closure.body();
    assert_eq!(supplied, objects.len());
    assert_eq!(proof.validated_contexts(), 12);
    assert_eq!(proof.root().content_length(), 1_u64 << 61);
    let mut work = FileBodyTraversal::new(copy_private(proof.root()), &index).unwrap();
    let mut recovered = 0;
    while let Some(expected) = work.next_object() {
        work = FileBodyTraversal::resume(copy_private(work.checkpoint()), &index).unwrap();
        assert_eq!(work.next_object(), Some(expected));
        work.supply(&objects[&expected.object_id]).unwrap();
        recovered += 1;
        assert!(
            recovered <= 12,
            "recovery must retain DAG context deduplication"
        );
    }
    assert_eq!(recovered, supplied);
    assert_eq!(work.finish().unwrap().validated_contexts(), 12);
}
