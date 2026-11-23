use super::*;
use protocol_types::codec::{DecodeError, Encoder, SchemaVersion};

pub(super) fn replace(
    arena: &mut Arena,
    source: Arc<ManifestDescriptor>,
    range: Range<u64>,
    replacement: Arc<ManifestDescriptor>,
    recover_every_step: bool,
) -> (Arc<ManifestDescriptor>, Vec<ObjectId>, Vec<ObjectId>) {
    let length = source.content_length() - (range.end - range.start) + replacement.content_length();
    let mut replace = ManifestReplace::new(source, range.clone(), replacement).unwrap();
    assert_eq!(replace.range(), range);
    assert_eq!(replace.content_length(), length);
    assert_eq!(replace.domain(), DOMAIN);
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    loop {
        if recover_every_step {
            replace = restore(replace);
        }
        if let Some(binding) = replace.next_object() {
            assert_eq!(binding.kind, CipherKind::ManifestBranch);
            assert!(replace.pending_manifest().is_none());
            reads.push(binding.object_id);
            replace.supply(&arena.objects[&binding.object_id]).unwrap();
        } else if let Some(pending) = replace.pending_manifest() {
            let sealed = seal_manifest(
                DOMAIN,
                pending.node(),
                pending.position(),
                &mut arena.entropy,
            )
            .unwrap();
            writes.push(sealed.object.id());
            if recover_every_step {
                assert_eq!(arena.objects[&sealed.object.id()], sealed.object);
                replace = restore(replace);
            }
            arena
                .objects
                .insert(sealed.object.id(), sealed.object.clone());
            replace.accept_manifest(sealed).unwrap();
        } else {
            break;
        }
    }
    assert_eq!(replace.root().unwrap().content_length(), length);
    (replace.into_root().unwrap(), reads, writes)
}

fn restore(replace: ManifestReplace) -> ManifestReplace {
    let bytes = Zeroizing::new(replace.to_canonical_bytes());
    let recovered = ManifestReplace::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(*Zeroizing::new(recovered.to_canonical_bytes()), *bytes);
    recovered
}

fn descriptor(
    root: &ManifestDescriptor,
    domain: AccessDomainId,
    key: [u8; 32],
    height: u64,
    length: u64,
) -> ManifestDescriptor {
    let mut binding = root.binding();
    binding.domain_id = domain;
    ManifestDescriptor::new(binding, ObjectKey::from_bytes(key), height, length).unwrap()
}

fn checkpoint(
    source: &ManifestDescriptor,
    range: Range<u64>,
    replacement: &ManifestDescriptor,
    step: impl FnOnce(&mut Encoder),
) -> Zeroizing<Vec<u8>> {
    let mut encoder = Encoder::default();
    encoder.array(5);
    SchemaVersion.encode(&mut encoder);
    source.encode(&mut encoder);
    encoder.array(2);
    encoder.unsigned(range.start);
    encoder.unsigned(range.end);
    replacement.encode(&mut encoder);
    step(&mut encoder);
    Zeroizing::new(encoder.into_bytes())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn replacement_checkpoints_reject_request_drift_and_inconsistent_intermediate_spans() {
    let mut arena = Arena::new();
    let source = arena.leaf(128, b's');
    let replacement = arena.leaf(1, b'r');
    let prefix = arena.leaf(65, b's');
    let left = arena.leaf(64, b's');
    let suffix = arena.leaf(63, b's');
    let initial =
        ManifestReplace::new(Arc::clone(&source), 64..65, Arc::clone(&replacement)).unwrap();
    let bytes = Zeroizing::new(initial.to_canonical_bytes());
    for end in 0..bytes.len() {
        assert!(ManifestReplace::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, value) in [(0, 0x84), (1, 2)] {
        let mut bad = Zeroizing::new(bytes.to_vec());
        bad[offset] = value;
        assert!(ManifestReplace::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(ManifestReplace::from_canonical_bytes(&trailing).is_err());
    for fields in [2, 3] {
        let bytes = checkpoint(&source, 64..65, &replacement, |encoder| {
            encoder.array(fields);
            encoder.unsigned(if fields == 2 { 5 } else { 0 });
        });
        assert!(matches!(
            ManifestReplace::from_canonical_bytes(&bytes),
            Err(DecodeError::UnsupportedProfile)
        ));
    }
    for field in 0..4 {
        let changed = descriptor(
            &source,
            if field == 0 {
                AccessDomainId::from_bytes([99; 32])
            } else {
                DOMAIN
            },
            if field == 1 {
                [99; 32]
            } else {
                *source.key().expose_secret()
            },
            u64::from(field == 2),
            128 + u64::from(field == 3),
        );
        let split = ManifestSplit::new(changed, 65).unwrap();
        let bytes = checkpoint(&source, 64..65, &replacement, |encoder| {
            encoder.array(2);
            encoder.unsigned(0);
            split.encode(encoder);
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
    }
    for (root, offset) in [(&source, 64), (&prefix, 65), (&prefix, 63)] {
        let split = ManifestSplit::new(Arc::clone(root), offset).unwrap();
        let bytes = checkpoint(&source, 64..65, &replacement, |encoder| {
            encoder.array(3);
            encoder.unsigned(1);
            split.encode(encoder);
            suffix.encode(encoder);
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
    }
    for phase in [2, 3] {
        // Both concatenations are internally valid; only the fixed outer
        // request reveals their incorrect intermediate or final span.
        let concat = ManifestConcat::new(Arc::clone(&left), Arc::clone(&suffix)).unwrap();
        let bytes = checkpoint(&source, 64..65, &replacement, |encoder| {
            encoder.array(if phase == 2 { 3 } else { 2 });
            encoder.unsigned(phase);
            concat.encode(encoder);
            if phase == 2 {
                suffix.encode(encoder);
            }
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
    }
    for taller_suffix in [false, true] {
        let original = descriptor(&source, DOMAIN, *source.key().expose_secret(), 0, 8192);
        let prefix = Arc::new(descriptor(
            &prefix,
            DOMAIN,
            *prefix.key().expose_secret(),
            u64::from(!taller_suffix),
            4096,
        ));
        let suffix = descriptor(
            &suffix,
            DOMAIN,
            *suffix.key().expose_secret(),
            u64::from(taller_suffix),
            4096,
        );
        let split = ManifestSplit::new(prefix, 1).unwrap();
        let bytes = checkpoint(&original, 1..4096, &replacement, |encoder| {
            encoder.array(3);
            encoder.unsigned(1);
            split.encode(encoder);
            suffix.encode(encoder);
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
    }
    for wrong_domain in [false, true] {
        let changed_suffix = descriptor(
            &suffix,
            if wrong_domain {
                AccessDomainId::from_bytes([99; 32])
            } else {
                DOMAIN
            },
            *suffix.key().expose_secret(),
            0,
            63 + u64::from(!wrong_domain),
        );
        let concat = ManifestConcat::new(Arc::clone(&left), Arc::clone(&replacement)).unwrap();
        let bytes = checkpoint(&source, 64..65, &replacement, |encoder| {
            encoder.array(3);
            encoder.unsigned(2);
            concat.encode(encoder);
            changed_suffix.encode(encoder);
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
        let changed_result = descriptor(
            &source,
            if wrong_domain {
                AccessDomainId::from_bytes([99; 32])
            } else {
                DOMAIN
            },
            *source.key().expose_secret(),
            0,
            128 + u64::from(!wrong_domain),
        );
        let bytes = checkpoint(&source, 64..65, &replacement, |encoder| {
            encoder.array(2);
            encoder.unsigned(4);
            changed_result.encode(encoder);
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
    }
    let huge = arena.tree(8, 128, 128, b'h');
    for (source, range, replacement) in [(&source, 65..129, &replacement), (&huge, 0..0, &huge)] {
        let bytes = checkpoint(source, range, replacement, |_| {});
        assert!(matches!(
            ManifestReplace::from_canonical_bytes(&bytes),
            Err(DecodeError::InvalidValue)
        ));
    }

    let empty = arena.leaf(0, 0);
    let mut split = ManifestSplit::new(Arc::clone(&empty), 0).unwrap();
    split
        .supply(&arena.objects[&empty.binding().object_id])
        .unwrap();
    assert!(split.is_complete());
    for phase in [0, 1] {
        let bytes = checkpoint(&empty, 0..0, &replacement, |encoder| {
            encoder.array(if phase == 0 { 2 } else { 3 });
            encoder.unsigned(phase);
            split.encode(encoder);
            if phase == 1 {
                empty.encode(encoder);
            }
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
    }
    let mut concat = ManifestConcat::new(Arc::clone(&empty), Arc::clone(&replacement)).unwrap();
    while let Some(binding) = concat.next_object() {
        concat.supply(&arena.objects[&binding.object_id]).unwrap();
    }
    assert!(concat.root().is_some());
    for phase in [2, 3] {
        let bytes = checkpoint(&empty, 0..0, &replacement, |encoder| {
            encoder.array(if phase == 2 { 3 } else { 2 });
            encoder.unsigned(phase);
            concat.encode(encoder);
            if phase == 2 {
                empty.encode(encoder);
            }
        });
        assert!(ManifestReplace::from_canonical_bytes(&bytes).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn aligned_range_replacement_insertion_and_deletion_preserve_binary_prefixes_and_suffixes() {
    let mut arena = Arena::new();
    let pieces: [&[u8]; 3] = [b"ab", b"\0\xff", b"xyz"];
    let chunks = pieces.iter().map(|bytes| arena.chunk(bytes)).collect();
    let source = Arc::new(arena.node(ManifestNode::Leaf(chunks), ManifestPosition::Root));
    let empty = arena.leaf(0, 0);
    let chunk = arena.chunk(b"\xff\0");
    let replacement = Arc::new(arena.node(ManifestNode::Leaf(vec![chunk]), ManifestPosition::Root));
    let bytes = pieces.concat();
    for start in [0, 2, 4, 7] {
        for end in [0, 2, 4, 7].into_iter().filter(|end| *end >= start) {
            for replacement in [&empty, &replacement] {
                let (root, _, _) = replace(
                    &mut arena,
                    Arc::clone(&source),
                    start..end,
                    Arc::clone(replacement),
                    false,
                );
                let expected: Vec<_> = bytes[..usize::try_from(start).unwrap()]
                    .iter()
                    .copied()
                    .chain(arena.bytes(replacement, 0..replacement.content_length()))
                    .chain(bytes[usize::try_from(end).unwrap()..].iter().copied())
                    .collect();
                assert_eq!(arena.bytes(&root, 0..root.content_length()), expected);
                arena.validate(&root);
            }
        }
    }
    let (root, _, _) = replace(
        &mut arena,
        Arc::clone(&empty),
        0..0,
        Arc::clone(&replacement),
        false,
    );
    assert_eq!(arena.bytes(&root, 0..2), b"\xff\0");
    let (root, _, _) = replace(
        &mut arena,
        Arc::clone(&empty),
        0..0,
        Arc::clone(&empty),
        false,
    );
    arena.validate(&root);
    assert_eq!(root.content_length(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn replacement_checkpoints_retain_fixed_inputs_and_published_keys_across_all_steps() {
    let mut arena = Arena::new();
    let empty = arena.leaf(0, 0);
    let leaf = arena.leaf(128, b'l');
    let short = arena.leaf(1, b'r');
    let branch = arena.tree(2, 2, 128, b'b');
    let huge = arena.tree(8, 128, 128, b'h');
    for (source, range, replacement) in [
        (&empty, 0..0, &empty),
        (&empty, 0..0, &short),
        (&leaf, 0..128, &empty),
        (&leaf, 1..127, &short),
        (&branch, 129..branch.content_length() - 129, &leaf),
        (
            &huge,
            huge.content_length() / 2..huge.content_length() / 2 + 1,
            &short,
        ),
        (&short, 1..1, &huge),
    ] {
        let seed = arena.entropy.0;
        let (expected, expected_reads, expected_writes) = replace(
            &mut arena,
            Arc::clone(source),
            range.clone(),
            Arc::clone(replacement),
            false,
        );
        arena.entropy.0 = seed;
        let (root, reads, writes) = replace(
            &mut arena,
            Arc::clone(source),
            range.clone(),
            Arc::clone(replacement),
            true,
        );
        assert_eq!(
            *Zeroizing::new(root.to_canonical_bytes()),
            *Zeroizing::new(expected.to_canonical_bytes())
        );
        assert_eq!(reads, expected_reads);
        assert_eq!(writes, expected_writes);
        let paths = source.height() + replacement.height() + 2;
        assert!(reads.len() as u64 <= 32 * paths);
        assert!(writes.len() as u64 <= 24 * paths);
        if range.start > 0 {
            assert_eq!(
                arena.bytes(&root, range.start - 1..range.start),
                arena.bytes(source, range.start - 1..range.start)
            );
        }
        let suffix = range.start + replacement.content_length();
        if range.end < source.content_length() {
            assert_eq!(
                arena.bytes(&root, suffix..suffix + 1),
                arena.bytes(source, range.end..range.end + 1)
            );
        }
        if replacement.content_length() > 0 {
            assert_eq!(
                arena.bytes(&root, range.start..range.start + 1),
                arena.bytes(replacement, 0..1)
            );
        }
        arena.validate(&root);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_ranges_domains_and_result_overflow_fail_before_object_io() {
    let mut arena = Arena::new();
    let source = arena.leaf(1, b'x');
    let huge = arena.tree(8, 128, 128, b'h');
    for range in [Range { start: 1, end: 0 }, 0..2, u64::MAX..u64::MAX] {
        assert!(matches!(
            ManifestReplace::new(Arc::clone(&source), range, Arc::clone(&source)),
            Err(ObjectError::InvalidRange)
        ));
    }
    let wrong_domain = descriptor(&source, AccessDomainId::from_bytes([99; 32]), [1; 32], 0, 1);
    assert!(matches!(
        ManifestReplace::new(Arc::clone(&source), 0..1, wrong_domain),
        Err(ObjectError::WrongDomain)
    ));
    assert!(matches!(
        ManifestReplace::new(Arc::clone(&huge), 0..0, Arc::clone(&huge)),
        Err(ObjectError::LengthOverflow)
    ));
    assert!(matches!(
        ManifestReplace::new(
            Arc::clone(&source),
            0..0,
            descriptor(&source, DOMAIN, [1; 32], u64::MAX, u64::MAX)
        ),
        Err(ObjectError::InvalidDescriptor)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn constructed_replacement_is_not_availability_proof_and_does_not_change_the_original() {
    let mut arena = Arena::new();
    let source = arena.leaf(128, b's');
    let chunk = arena.chunk(b"r");
    let missing = chunk.binding().object_id;
    let replacement = Arc::new(arena.node(ManifestNode::Leaf(vec![chunk]), ManifestPosition::Root));
    arena.objects.remove(&missing);
    let (root, reads, _) = replace(&mut arena, Arc::clone(&source), 1..2, replacement, false);
    assert!(!reads.contains(&missing));
    assert_eq!(arena.bytes(&source, 0..128), vec![b's'; 128]);
    let mut validation = FileBodyValidation::new(root, &arena.index).unwrap();
    let mut saw_missing = false;
    while let Some(binding) = validation.next_object() {
        let Some(object) = arena.objects.get(&binding.object_id) else {
            assert_eq!(binding.object_id, missing);
            saw_missing = true;
            break;
        };
        validation.supply(object).unwrap();
    }
    assert!(saw_missing);
    assert!(matches!(
        validation.finish(),
        Err(ObjectError::IncompleteValidation)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unaligned_cuts_and_bad_inputs_keep_the_fixed_request_and_original_global_interval() {
    let mut arena = Arena::new();
    let chunks = [b"ab", b"cd", b"ef"].map(|bytes| arena.chunk(bytes)).into();
    let source = Arc::new(arena.node(ManifestNode::Leaf(chunks), ManifestPosition::Root));
    let empty = arena.leaf(0, 0);
    for (range, start, end) in [(1..4, 0, 2), (2..5, 4, 6)] {
        let mut replace =
            ManifestReplace::new(Arc::clone(&source), range.clone(), Arc::clone(&empty)).unwrap();
        loop {
            replace = restore(replace);
            let before = Zeroizing::new(replace.to_canonical_bytes());
            if let Some(binding) = replace.next_object() {
                let mut bad = arena.objects[&binding.object_id].clone();
                bad.ciphertext[0] ^= 1;
                assert!(replace.supply(&bad).is_err());
                assert_eq!(*Zeroizing::new(replace.to_canonical_bytes()), *before);
                match replace.supply(&arena.objects[&binding.object_id]) {
                    Ok(()) => {}
                    Err(error) => {
                        assert_eq!(error, ObjectError::UnalignedCut { start, end });
                        assert_eq!(*Zeroizing::new(replace.to_canonical_bytes()), *before);
                        assert_eq!(replace.range(), range);
                        assert!(matches!(
                            replace.into_root(),
                            Err(ObjectError::IncompleteBuild)
                        ));
                        break;
                    }
                }
            } else if let Some(pending) = replace.pending_manifest() {
                let sealed = seal_manifest(
                    DOMAIN,
                    pending.node(),
                    pending.position(),
                    &mut arena.entropy,
                )
                .unwrap();
                let wrong = seal_manifest(
                    DOMAIN,
                    &ManifestNode::EmptyRoot,
                    ManifestPosition::Root,
                    &mut arena.entropy,
                )
                .unwrap();
                assert_eq!(
                    replace.accept_manifest(wrong),
                    Err(ObjectError::PreparationMismatch)
                );
                assert_eq!(*Zeroizing::new(replace.to_canonical_bytes()), *before);
                arena
                    .objects
                    .insert(sealed.object.id(), sealed.object.clone());
                replace = restore(replace);
                replace.accept_manifest(sealed).unwrap();
            } else {
                panic!("a cut inside a chunk must remain pending");
            }
        }
    }
}
