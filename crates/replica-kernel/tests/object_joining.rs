use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use protocol_crypto::{
    DomainIndexKey, EntropySource, EntropyUnavailable, ObjectBinding, ObjectKey,
};
use protocol_types::cipher::{CipherKind, CipherObjectV1};
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, ObjectId};
use replica_kernel::objects::{
    ChunkDescriptor, FileBodyValidation, FileRangeReader, ManifestConcat, ManifestDescriptor,
    ManifestNode, ManifestPosition, ManifestReplace, ManifestSplit, ObjectError, seal_chunk,
    seal_manifest,
};
use zeroize::Zeroizing;

const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([1; 32]);

#[path = "object_joining/edit_building.rs"]
mod edit_building;
#[path = "object_joining/editing.rs"]
mod editing;
#[path = "object_joining/replacing.rs"]
mod replacing;
#[path = "object_joining/splitting.rs"]
mod splitting;

struct Entropy(u64);

impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        *output = *blake3::hash(&self.0.to_be_bytes()).as_bytes();
        self.0 += 1;
        Ok(())
    }
}

struct Arena {
    index: DomainIndexKey,
    entropy: Entropy,
    objects: BTreeMap<ObjectId, CipherObjectV1>,
}

fn copy<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

impl Arena {
    fn new() -> Self {
        Self {
            index: DomainIndexKey::from_bytes(DOMAIN, [2; 32]),
            entropy: Entropy(0),
            objects: BTreeMap::new(),
        }
    }

    fn chunk(&mut self, bytes: &[u8]) -> ChunkDescriptor {
        let chunk = seal_chunk(&self.index, bytes, &mut self.entropy).unwrap();
        self.objects.insert(chunk.object.id(), chunk.object);
        chunk.descriptor
    }

    fn node(&mut self, node: ManifestNode, position: ManifestPosition) -> ManifestDescriptor {
        let sealed = seal_manifest(DOMAIN, &node, position, &mut self.entropy).unwrap();
        self.objects.insert(sealed.object.id(), sealed.object);
        sealed.descriptor
    }

    fn leaf(&mut self, count: usize, byte: u8) -> Arc<ManifestDescriptor> {
        let node = if count == 0 {
            ManifestNode::EmptyRoot
        } else {
            let chunk = self.chunk(&[byte]);
            ManifestNode::Leaf((0..count).map(|_| copy(&chunk)).collect())
        };
        Arc::new(self.node(node, ManifestPosition::Root))
    }

    // A repeated DAG models enormous logical files using O(height) objects.
    fn tree(
        &mut self,
        height: u64,
        root_entries: usize,
        child_entries: usize,
        byte: u8,
    ) -> Arc<ManifestDescriptor> {
        if height == 0 {
            return self.leaf(root_entries, byte);
        }
        let chunk = self.chunk(&[byte]);
        let mut descriptor = self.node(
            ManifestNode::Leaf((0..child_entries).map(|_| copy(&chunk)).collect()),
            ManifestPosition::Child,
        );
        for level in 1..=height {
            let count = if level == height {
                root_entries
            } else {
                child_entries
            };
            descriptor = self.node(
                ManifestNode::Branch((0..count).map(|_| copy(&descriptor)).collect()),
                if level == height {
                    ManifestPosition::Root
                } else {
                    ManifestPosition::Child
                },
            );
        }
        Arc::new(descriptor)
    }

    fn join(
        &mut self,
        left: Arc<ManifestDescriptor>,
        right: Arc<ManifestDescriptor>,
    ) -> (Arc<ManifestDescriptor>, Vec<ObjectId>, Vec<ObjectId>) {
        let length = left.content_length() + right.content_length();
        let mut join = ManifestConcat::new(left, right).unwrap();
        assert_eq!(join.domain(), DOMAIN);
        assert_eq!(join.content_length(), length);
        let mut read = Vec::new();
        let mut written = Vec::new();
        loop {
            if let Some(binding) = join.next_object() {
                assert!(join.pending_manifest().is_none());
                read.push(binding.object_id);
                join.supply(&self.objects[&binding.object_id]).unwrap();
            } else if let Some(pending) = join.pending_manifest() {
                let sealed = seal_manifest(
                    DOMAIN,
                    pending.node(),
                    pending.position(),
                    &mut self.entropy,
                )
                .unwrap();
                written.push(sealed.object.id());
                self.objects
                    .insert(sealed.object.id(), sealed.object.clone());
                join.accept_manifest(sealed).unwrap();
            } else {
                break;
            }
        }
        assert!(join.root().is_some());
        let root = join.into_root().unwrap();
        assert_eq!(root.content_length(), length);
        (root, read, written)
    }

    fn bytes(&self, root: &Arc<ManifestDescriptor>, range: Range<u64>) -> Vec<u8> {
        let mut reader =
            FileRangeReader::new(Arc::clone(root), &self.index, range.clone()).unwrap();
        let mut bytes = Vec::new();
        while let Some(binding) = reader.next_object() {
            if let Some(fragment) = reader.supply(&self.objects[&binding.object_id]).unwrap() {
                assert_eq!(fragment.offset(), range.start + bytes.len() as u64);
                bytes.extend_from_slice(fragment.as_bytes());
            }
        }
        reader.finish().unwrap();
        bytes
    }

    fn validate(&self, root: &Arc<ManifestDescriptor>) {
        let mut body = FileBodyValidation::new(Arc::clone(root), &self.index).unwrap();
        while let Some(binding) = body.next_object() {
            body.supply(&self.objects[&binding.object_id]).unwrap();
        }
        assert_eq!(
            body.finish().unwrap().root().content_length(),
            root.content_length()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn leaf_occupancy_boundaries_join_without_duplicating_chunks_and_empty_roots_are_identities() {
    let mut arena = Arena::new();
    for left_count in [0, 1, 63, 64, 65, 127, 128] {
        for right_count in [0, 1, 63, 64, 65, 127, 128] {
            let left = arena.leaf(left_count, 0);
            let right = arena.leaf(right_count, 0xff);
            let (root, read, written) = arena.join(Arc::clone(&left), Arc::clone(&right));
            assert_eq!(read.len(), 2);
            let expected: Vec<_> = std::iter::repeat_n(0, left_count)
                .chain(std::iter::repeat_n(0xff, right_count))
                .collect();
            assert_eq!(arena.bytes(&root, 0..root.content_length()), expected);
            arena.validate(&root);
            if left_count == 0 || right_count == 0 {
                assert!(written.is_empty());
                assert!(Arc::ptr_eq(
                    &root,
                    if left_count == 0 { &right } else { &left }
                ));
            } else {
                assert_eq!(
                    written.len(),
                    if left_count + right_count <= 128 {
                        1
                    } else {
                        3
                    }
                );
                assert_eq!(root.height(), u64::from(left_count + right_count > 128));
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn equal_height_branch_roots_rebalance_small_roots_and_reuse_all_descendants() {
    let mut arena = Arena::new();
    for left_count in [2, 63, 64, 127, 128] {
        for right_count in [2, 63, 64, 127, 128] {
            let left = arena.tree(1, left_count, 64, b'l');
            let right = arena.tree(1, right_count, 64, b'r');
            let seam = left.content_length();
            let (root, read, written) = arena.join(left, right);
            assert_eq!(read.len(), 2);
            assert_eq!(
                written.len(),
                if left_count + right_count <= 128 {
                    1
                } else {
                    3
                }
            );
            assert_eq!(arena.bytes(&root, seam - 1..seam + 1), b"lr");
            assert_eq!(arena.bytes(&root, 0..1), b"l");
            assert_eq!(
                arena.bytes(&root, root.content_length() - 1..root.content_length()),
                b"r"
            );
            arena.validate(&root);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unequal_heights_visit_one_spine_and_propagate_splits_in_both_directions_at_two_to_the_sixty_third_byte()
 {
    let mut arena = Arena::new();
    for height in [1, 2, 8] {
        for root_count in [2, 128] {
            for tall_first in [false, true] {
                let tall = arena.tree(height, root_count, 128, b't');
                if height == 8 && root_count == 128 {
                    assert_eq!(tall.content_length(), 1_u64 << 63);
                }
                let short = arena.leaf(1, b's');
                let (left, right) = if tall_first {
                    (tall, short)
                } else {
                    (short, tall)
                };
                let seam = left.content_length();
                let (root, read, written) = arena.join(left, right);
                assert_eq!(read.len() as u64, height + 2);
                assert!(written.len() as u64 <= 2 * (height + 1) + 1);
                assert_eq!(
                    arena.bytes(&root, seam - 1..seam + 1),
                    if tall_first { b"ts" } else { b"st" }
                );
                assert_eq!(root.height(), height + u64::from(root_count == 128));
                arena.validate(&root);
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_supplies_and_substituted_proposals_do_not_consume_the_original_step() {
    struct NoEntropy;
    impl EntropySource for NoEntropy {
        fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            Err(EntropyUnavailable)
        }
    }

    let mut arena = Arena::new();
    let left = arena.leaf(1, b'a');
    let right = arena.leaf(1, b'b');
    let mut join = ManifestConcat::new(Arc::clone(&left), right).unwrap();
    while let Some(binding) = join.next_object() {
        let valid = &arena.objects[&binding.object_id];
        let mut wrong = valid.clone();
        wrong.ciphertext[0] ^= 1;
        assert!(join.supply(&wrong).is_err());
        assert_eq!(join.next_object(), Some(binding));
        assert!(join.pending_manifest().is_none());
        join.supply(valid).unwrap();
    }
    assert!(matches!(
        join.supply(&arena.objects[&left.binding().object_id]),
        Err(ObjectError::PendingOutput)
    ));
    let pending = join.pending_manifest().unwrap();
    let expected = Zeroizing::new(pending.node().to_canonical_bytes());
    assert!(seal_manifest(DOMAIN, pending.node(), pending.position(), &mut NoEntropy).is_err());
    assert_eq!(
        *Zeroizing::new(join.pending_manifest().unwrap().node().to_canonical_bytes()),
        *expected
    );

    let wrong = arena.chunk(b"wrong");
    let wrong = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(vec![wrong]),
        ManifestPosition::Root,
        &mut arena.entropy,
    )
    .unwrap();
    assert_eq!(
        join.accept_manifest(wrong),
        Err(ObjectError::PreparationMismatch)
    );
    assert_eq!(
        *Zeroizing::new(join.pending_manifest().unwrap().node().to_canonical_bytes()),
        *expected
    );
    let pending = join.pending_manifest().unwrap();
    let correct = seal_manifest(
        DOMAIN,
        pending.node(),
        pending.position(),
        &mut arena.entropy,
    )
    .unwrap();
    let id = correct.object.id();
    arena.objects.insert(id, correct.object.clone());
    join.accept_manifest(correct).unwrap();
    assert!(matches!(
        join.supply(&arena.objects[&id]),
        Err(ObjectError::ValidationComplete)
    ));
    let root = join.into_root().unwrap();
    assert_eq!(arena.bytes(&root, 0..2), b"ab");
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_impossible_height_and_length_overflow_fail_before_any_object_step() {
    let mut arena = Arena::new();
    let valid = arena.leaf(1, 0);
    let claimed = |domain, height, length| {
        ManifestDescriptor::new(
            ObjectBinding {
                object_id: ObjectId::from_bytes([3; 32]),
                domain_id: domain,
                kind: CipherKind::ManifestBranch,
                plaintext_length: 3,
            },
            ObjectKey::from_bytes([4; 32]),
            height,
            length,
        )
        .unwrap()
    };
    assert!(matches!(
        ManifestConcat::new(
            Arc::clone(&valid),
            claimed(AccessDomainId::from_bytes([5; 32]), 0, 1)
        ),
        Err(ObjectError::WrongDomain)
    ));
    assert!(matches!(
        ManifestConcat::new(Arc::clone(&valid), claimed(DOMAIN, u64::MAX, 1)),
        Err(ObjectError::InvalidDescriptor)
    ));
    assert!(matches!(
        ManifestConcat::new(Arc::clone(&valid), claimed(DOMAIN, 0, u64::MAX)),
        Err(ObjectError::LengthOverflow)
    ));
    assert!(matches!(
        ManifestConcat::new(valid, arena.leaf(1, 1))
            .unwrap()
            .into_root(),
        Err(ObjectError::IncompleteBuild)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_root_contexts_are_checked_and_joining_an_untouched_missing_subtree_is_not_body_validation()
 {
    let mut arena = Arena::new();
    let prefix = arena.tree(0, 64, 64, b'p');
    let boundary = arena.tree(0, 128, 128, b'b');
    let left = Arc::new(arena.node(
        ManifestNode::Branch(vec![copy(prefix.as_ref()), copy(boundary.as_ref())]),
        ManifestPosition::Root,
    ));
    let right = arena.leaf(1, b'r');
    let root_object = arena.objects[&left.binding().object_id].clone();
    for field in 0..3 {
        let changed = ManifestDescriptor::new(
            left.binding(),
            ObjectKey::from_bytes(if field == 0 {
                [9; 32]
            } else {
                *left.key().expose_secret()
            }),
            left.height() + u64::from(field == 1),
            left.content_length() + u64::from(field == 2),
        )
        .unwrap();
        // The height mutation must still satisfy the root's arithmetic lower
        // bound, so use a sufficiently large declared length in that case.
        let changed = if field == 1 {
            ManifestDescriptor::new(
                changed.binding(),
                ObjectKey::from_bytes(*changed.key().expose_secret()),
                changed.height(),
                8192,
            )
            .unwrap()
        } else {
            changed
        };
        let mut join = ManifestConcat::new(changed, Arc::clone(&right)).unwrap();
        let pending = join.next_object();
        assert!(join.supply(&root_object).is_err());
        assert_eq!(join.next_object(), pending);
    }

    arena.objects.remove(&prefix.binding().object_id);
    let (root, reads, _) = arena.join(left, right);
    assert_eq!(reads.len(), 3);
    assert!(!reads.contains(&prefix.binding().object_id));
    assert_eq!(
        arena.bytes(&root, root.content_length() - 2..root.content_length()),
        b"br"
    );
    let mut validation = FileBodyValidation::new(Arc::clone(&root), &arena.index).unwrap();
    while let Some(binding) = validation.next_object() {
        let Some(object) = arena.objects.get(&binding.object_id) else {
            assert_eq!(binding.object_id, prefix.binding().object_id);
            break;
        };
        validation.supply(object).unwrap();
    }
    assert!(matches!(
        validation.finish(),
        Err(ObjectError::IncompleteValidation)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn concat_checkpoints_resume_every_read_proposal_and_partial_batch_without_replacing_published_objects()
 {
    fn restore(concat: ManifestConcat) -> ManifestConcat {
        let bytes = Zeroizing::new(concat.to_canonical_bytes());
        let recovered = ManifestConcat::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(*Zeroizing::new(recovered.to_canonical_bytes()), *bytes);
        recovered
    }

    let mut arena = Arena::new();
    let empty = arena.leaf(0, 0);
    let short = arena.leaf(1, b's');
    let full = arena.leaf(128, b'f');
    let tall = arena.tree(8, 128, 128, b't');
    for (left, right) in [
        (&empty, &empty),
        (&empty, &short),
        (&short, &empty),
        (&short, &short),
        (&full, &short),
        (&short, &full),
        (&tall, &short),
        (&short, &tall),
        (&tall, &full),
    ] {
        let seed = arena.entropy.0;
        let (expected, expected_reads, expected_writes) =
            arena.join(Arc::clone(left), Arc::clone(right));
        arena.entropy.0 = seed;
        let mut concat = ManifestConcat::new(Arc::clone(left), Arc::clone(right)).unwrap();
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        loop {
            concat = restore(concat);
            if let Some(binding) = concat.next_object() {
                reads.push(binding.object_id);
                concat.supply(&arena.objects[&binding.object_id]).unwrap();
            } else if let Some(pending) = concat.pending_manifest() {
                let sealed = seal_manifest(
                    DOMAIN,
                    pending.node(),
                    pending.position(),
                    &mut arena.entropy,
                )
                .unwrap();
                writes.push(sealed.object.id());
                let published = arena.objects.get(&sealed.object.id()).unwrap();
                assert_eq!(published, &sealed.object);
                // Recovery after publication must still accept the very same
                // object and key, not reseal or consume the next proposal.
                concat = restore(concat);
                concat.accept_manifest(sealed).unwrap();
            } else {
                break;
            }
        }
        let recovered = concat.into_root().unwrap();
        assert_eq!(recovered.binding(), expected.binding());
        assert_eq!(
            recovered.key().expose_secret(),
            expected.key().expose_secret()
        );
        assert_eq!(reads, expected_reads);
        assert_eq!(writes, expected_writes);
        arena.validate(&recovered);
    }
}
