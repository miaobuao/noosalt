use super::*;

fn split(
    arena: &mut Arena,
    source: Arc<ManifestDescriptor>,
    offset: u64,
) -> (
    Arc<ManifestDescriptor>,
    Arc<ManifestDescriptor>,
    Vec<ObjectId>,
    Vec<ObjectId>,
) {
    run_split(arena, source, offset, false)
}

fn restore(split: ManifestSplit) -> ManifestSplit {
    let bytes = Zeroizing::new(split.to_canonical_bytes());
    let recovered = ManifestSplit::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(*Zeroizing::new(recovered.to_canonical_bytes()), *bytes);
    assert_eq!(
        *Zeroizing::new(recovered.source().to_canonical_bytes()),
        *Zeroizing::new(split.source().to_canonical_bytes())
    );
    recovered
}

fn run_split(
    arena: &mut Arena,
    source: Arc<ManifestDescriptor>,
    offset: u64,
    recover_every_step: bool,
) -> (
    Arc<ManifestDescriptor>,
    Arc<ManifestDescriptor>,
    Vec<ObjectId>,
    Vec<ObjectId>,
) {
    let length = source.content_length();
    let mut split = ManifestSplit::new(source, offset).unwrap();
    assert_eq!(split.domain(), DOMAIN);
    assert_eq!(split.content_length(), length);
    assert_eq!(split.offset(), offset);
    let mut read = Vec::new();
    let mut written = Vec::new();
    loop {
        if recover_every_step {
            split = restore(split);
        }
        if let Some(binding) = split.next_object() {
            assert!(split.pending_manifest().is_none());
            assert_eq!(binding.kind, CipherKind::ManifestBranch);
            read.push(binding.object_id);
            split.supply(&arena.objects[&binding.object_id]).unwrap();
        } else if let Some(pending) = split.pending_manifest() {
            let sealed = seal_manifest(
                DOMAIN,
                pending.node(),
                pending.position(),
                &mut arena.entropy,
            )
            .unwrap();
            written.push(sealed.object.id());
            if recover_every_step {
                assert_eq!(arena.objects[&sealed.object.id()], sealed.object);
                split = restore(split);
            }
            arena
                .objects
                .insert(sealed.object.id(), sealed.object.clone());
            split.accept_manifest(sealed).unwrap();
        } else {
            break;
        }
    }
    assert!(split.is_complete());
    let roots = split.into_roots().unwrap();
    assert_eq!(roots.left().content_length(), offset);
    assert_eq!(roots.right().content_length(), length - offset);
    let (left, right) = roots.into_roots();
    arena.validate(&left);
    arena.validate(&right);
    (left, right, read, written)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn split_checkpoints_resume_every_read_publication_promotion_and_rebalancing_step() {
    let mut arena = Arena::new();
    let empty = arena.leaf(0, 0);
    let leaf = arena.leaf(128, b'l');
    let branch = arena.tree(1, 128, 128, b'b');
    let deep = arena.tree(2, 2, 128, b'd');
    let huge = arena.tree(8, 128, 128, b'h');
    for (source, offsets) in [
        (&empty, vec![0]),
        (&leaf, vec![0, 1, 127, 128]),
        (&branch, vec![128, 129, 65 * 128 + 65]),
        (&deep, vec![1, 128, 129, deep.content_length() - 1]),
        (&huge, vec![huge.content_length() / 2 + 129]),
    ] {
        for offset in offsets {
            let seed = arena.entropy.0;
            let (expected_left, expected_right, expected_reads, expected_writes) =
                split(&mut arena, Arc::clone(source), offset);
            arena.entropy.0 = seed;
            let (left, right, reads, writes) =
                run_split(&mut arena, Arc::clone(source), offset, true);
            for (actual, expected) in [(left, expected_left), (right, expected_right)] {
                assert_eq!(
                    *Zeroizing::new(actual.to_canonical_bytes()),
                    *Zeroizing::new(expected.to_canonical_bytes())
                );
            }
            assert_eq!(reads, expected_reads);
            assert_eq!(writes, expected_writes);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn binary_chunk_boundaries_preserve_both_halves_and_endpoint_cuts_reuse_the_original_root() {
    let mut arena = Arena::new();
    let pieces: [&[u8]; 3] = [b"ab", b"\0\xff", b"012"];
    let chunks = pieces.iter().map(|bytes| arena.chunk(bytes)).collect();
    let source = Arc::new(arena.node(ManifestNode::Leaf(chunks), ManifestPosition::Root));
    let bytes = pieces.concat();
    for offset in [0, 2, 4, 7] {
        let (left, right, read, written) = split(&mut arena, Arc::clone(&source), offset);
        assert_eq!(read.len(), 1);
        assert_eq!(
            arena.bytes(&left, 0..left.content_length()),
            bytes[..usize::try_from(offset).unwrap()]
        );
        assert_eq!(
            arena.bytes(&right, 0..right.content_length()),
            bytes[usize::try_from(offset).unwrap()..]
        );
        assert_eq!(
            written.len(),
            if offset == 0 || offset == 7 { 1 } else { 2 }
        );
        if offset == 0 {
            assert!(Arc::ptr_eq(&right, &source));
        } else if offset == 7 {
            assert!(Arc::ptr_eq(&left, &source));
        }
    }
    let empty = arena.leaf(0, 0);
    let (left, right, read, written) = split(&mut arena, Arc::clone(&empty), 0);
    assert_eq!(read.len(), 1);
    assert!(written.is_empty());
    assert!(Arc::ptr_eq(&left, &empty));
    assert!(Arc::ptr_eq(&right, &empty));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn leaf_cut_extremes_rebalance_minimum_occupancy_without_reading_or_resealing_chunks() {
    let mut arena = Arena::new();
    for count in [2, 63, 64, 65, 127, 128] {
        let source = arena.leaf(count, 0xff);
        for offset in std::collections::BTreeSet::from([1, count as u64 / 2, count as u64 - 1]) {
            let (left, right, read, written) = split(&mut arena, Arc::clone(&source), offset);
            assert_eq!(read.len(), 1);
            assert_eq!(written.len(), 2);
            assert_eq!(
                arena.bytes(&left, left.content_length() - 1..left.content_length()),
                b"\xff"
            );
            assert_eq!(arena.bytes(&right, 0..1), b"\xff");
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn heterogeneous_boundary_paths_preserve_prefix_and_suffix_order_through_join_rebalancing() {
    let mut arena = Arena::new();
    let left = arena.leaf(64, b'l');
    let middle = arena.leaf(128, b'm');
    let right = arena.leaf(64, b'r');
    let source = Arc::new(arena.node(
        ManifestNode::Branch(vec![
            copy(left.as_ref()),
            copy(middle.as_ref()),
            copy(right.as_ref()),
        ]),
        ManifestPosition::Root,
    ));
    let expected: Vec<_> = std::iter::repeat_n(b'l', 64)
        .chain(std::iter::repeat_n(b'm', 128))
        .chain(std::iter::repeat_n(b'r', 64))
        .collect();
    for offset in [65, 127, 191, 192] {
        let (left, right, _, _) = split(&mut arena, Arc::clone(&source), offset);
        assert_eq!(
            arena.bytes(&left, 0..left.content_length()),
            expected[..usize::try_from(offset).unwrap()]
        );
        assert_eq!(
            arena.bytes(&right, 0..right.content_length()),
            expected[usize::try_from(offset).unwrap()..]
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn deep_cuts_rebalance_both_sides_and_collapse_roots_without_materializing_huge_logical_files() {
    let mut arena = Arena::new();
    for (height, root_entries, child_entries) in [
        (1, 2, 64),
        (1, 128, 128),
        (2, 2, 128),
        (2, 128, 64),
        (8, 128, 128),
    ] {
        let source = arena.tree(height, root_entries, child_entries, b'x');
        let length = source.content_length();
        for offset in std::collections::BTreeSet::from([1, 64, 128, 129, length / 2, length - 1])
            .into_iter()
            .filter(|offset| *offset > 0 && *offset < length)
        {
            let (left, right, read, written) = split(&mut arena, Arc::clone(&source), offset);
            assert!(
                read.len() as u64 <= 12 * (height + 1),
                "height {height}, offset {offset}, reads {}",
                read.len()
            );
            assert!(
                written.len() as u64 <= 8 * (height + 1) + 2,
                "height {height}, offset {offset}, writes {}",
                written.len()
            );
            assert_eq!(
                arena.bytes(&left, left.content_length() - 1..left.content_length()),
                b"x"
            );
            assert_eq!(arena.bytes(&right, 0..1), b"x");
            if offset == 1 {
                assert_eq!(left.height(), 0);
            }
            if offset == length - 1 {
                assert_eq!(right.height(), 0);
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cuts_inside_chunks_report_exact_global_bounds_without_consuming_the_expected_node() {
    let mut arena = Arena::new();
    let chunk = arena.chunk(b"ab");
    let child = arena.node(
        ManifestNode::Leaf((0..64).map(|_| copy(&chunk)).collect()),
        ManifestPosition::Child,
    );
    let source = Arc::new(arena.node(
        ManifestNode::Branch((0..3).map(|_| copy(&child)).collect()),
        ManifestPosition::Root,
    ));
    for offset in [1, 129, 383] {
        let mut split = ManifestSplit::new(Arc::clone(&source), offset).unwrap();
        split
            .supply(&arena.objects[&source.binding().object_id])
            .unwrap();
        let binding = split.next_object().unwrap();
        for _ in 0..2 {
            split = restore(split);
            let before = Zeroizing::new(split.to_canonical_bytes());
            assert_eq!(
                split.supply(&arena.objects[&binding.object_id]),
                Err(ObjectError::UnalignedCut {
                    start: offset - 1,
                    end: offset + 1
                })
            );
            assert_eq!(split.next_object(), Some(binding));
            assert!(split.pending_manifest().is_none());
            assert!(!split.is_complete());
            assert_eq!(*Zeroizing::new(split.to_canonical_bytes()), *before);
        }
        assert!(matches!(
            split.into_roots(),
            Err(ObjectError::IncompleteBuild)
        ));
    }
    assert!(matches!(
        ManifestSplit::new(source, 385),
        Err(ObjectError::InvalidRange)
    ));
    let mut descriptor = child;
    for level in 1..=8 {
        let count = if level == 8 { 2 } else { 64 };
        descriptor = arena.node(
            ManifestNode::Branch((0..count).map(|_| copy(&descriptor)).collect()),
            if level == 8 {
                ManifestPosition::Root
            } else {
                ManifestPosition::Child
            },
        );
    }
    let length = descriptor.content_length();
    assert!(length > u32::MAX as u64);
    let mut split = ManifestSplit::new(descriptor, length - 1).unwrap();
    let mut reads = 0;
    while let Some(binding) = split.next_object() {
        split = restore(split);
        reads += 1;
        match split.supply(&arena.objects[&binding.object_id]) {
            Ok(()) => {}
            Err(error) => {
                assert_eq!(
                    error,
                    ObjectError::UnalignedCut {
                        start: length - 2,
                        end: length
                    }
                );
                assert_eq!(reads, 9);
                assert_eq!(split.next_object(), Some(binding));
                return;
            }
        }
    }
    panic!("a cut inside the last two-byte chunk must remain unaligned");
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn promoting_children_does_not_weaken_the_original_child_occupancy_check() {
    let mut arena = Arena::new();
    let chunk = arena.chunk(&[0; 64]);
    let malformed_child = arena.node(ManifestNode::Leaf(vec![chunk]), ManifestPosition::Root);
    let child_id = malformed_child.binding().object_id;
    let source = Arc::new(arena.node(
        ManifestNode::Branch(vec![copy(&malformed_child), malformed_child]),
        ManifestPosition::Root,
    ));
    let mut split = ManifestSplit::new(Arc::clone(&source), 64).unwrap();
    split
        .supply(&arena.objects[&source.binding().object_id])
        .unwrap();
    let binding = split.next_object().unwrap();
    assert_eq!(binding.object_id, child_id);
    assert_eq!(
        split.supply(&arena.objects[&child_id]),
        Err(ObjectError::InvalidOccupancy)
    );
    assert_eq!(split.next_object(), Some(binding));
    assert!(!split.is_complete());
    assert!(split.pending_manifest().is_none());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn corrupt_inputs_and_substituted_output_nodes_preserve_the_original_split_step() {
    let mut arena = Arena::new();
    let source = arena.leaf(128, b'x');
    let source_id = source.binding().object_id;
    let mut split = ManifestSplit::new(source, 1).unwrap();
    let mut damaged = arena.objects[&source_id].clone();
    damaged.ciphertext[0] ^= 1;
    assert!(split.supply(&damaged).is_err());
    assert_eq!(split.next_object().unwrap().object_id, source_id);
    split.supply(&arena.objects[&source_id]).unwrap();
    let pending = Zeroizing::new(
        split
            .pending_manifest()
            .unwrap()
            .node()
            .to_canonical_bytes(),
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
        split.accept_manifest(wrong),
        Err(ObjectError::PreparationMismatch)
    );
    assert_eq!(
        *Zeroizing::new(
            split
                .pending_manifest()
                .unwrap()
                .node()
                .to_canonical_bytes()
        ),
        *pending
    );
    assert_eq!(
        split.supply(&arena.objects[&source_id]),
        Err(ObjectError::PendingOutput)
    );
    while let Some(pending) = split.pending_manifest() {
        let sealed = seal_manifest(
            DOMAIN,
            pending.node(),
            pending.position(),
            &mut arena.entropy,
        )
        .unwrap();
        split.accept_manifest(sealed).unwrap();
    }
    assert!(split.is_complete());
    assert_eq!(
        split.supply(&arena.objects[&source_id]),
        Err(ObjectError::ValidationComplete)
    );
}
