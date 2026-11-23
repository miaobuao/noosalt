use replica_kernel::objects::{ChunkBoundary, EditBuildCheckpoint, FileEditBuilder};

use super::*;

fn recover<'a>(builder: FileEditBuilder<'a>, index: &'a DomainIndexKey) -> FileEditBuilder<'a> {
    let request = builder.next_object();
    let boundary = builder.boundary();
    let pending = builder.pending_bytes().map(blake3::hash);
    let proposal = builder
        .pending_manifest()
        .map(|p| (p.position(), Zeroizing::new(p.node().to_canonical_bytes())));
    let needs_input = builder.needs_input();
    let range = builder.rewritten_range();
    let root = builder
        .root()
        .map(|r| Zeroizing::new(r.to_canonical_bytes()));
    let state = builder.into_checkpoint();
    let processed = state.processed_length();
    let source = Zeroizing::new(state.source().to_canonical_bytes());
    let input = state.replacement_length();
    let eof = state.is_input_finished();
    let requested = state.range();
    let bytes = Zeroizing::new(state.to_canonical_bytes());
    let state = EditBuildCheckpoint::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(*Zeroizing::new(state.to_canonical_bytes()), *bytes);
    let builder = FileEditBuilder::resume(state, index).unwrap();
    assert_eq!(builder.next_object(), request);
    assert_eq!(builder.boundary(), boundary);
    assert_eq!(builder.pending_bytes().map(blake3::hash), pending);
    assert_eq!(
        builder
            .pending_manifest()
            .map(|p| (p.position(), Zeroizing::new(p.node().to_canonical_bytes()))),
        proposal
    );
    assert_eq!(builder.needs_input(), needs_input);
    assert_eq!(builder.rewritten_range(), range);
    assert_eq!(
        builder
            .root()
            .map(|r| Zeroizing::new(r.to_canonical_bytes())),
        root
    );
    assert_eq!(builder.processed_length(), processed);
    assert_eq!(
        *Zeroizing::new(builder.source().to_canonical_bytes()),
        *source
    );
    assert_eq!(builder.range(), requested);
    assert_eq!(builder.replacement_length(), input);
    assert_eq!(builder.is_input_finished(), eof);
    builder
}

fn construct(
    arena: &mut Arena,
    source: Arc<ManifestDescriptor>,
    range: Range<u64>,
    input: &[u8],
    read_budget: Option<usize>,
) -> (
    Arc<ManifestDescriptor>,
    Range<u64>,
    Vec<ChunkBoundary>,
    Vec<ObjectBinding>,
) {
    let mut builder = FileEditBuilder::new(source, &arena.index, range).unwrap();
    let mut position = 0;
    let mut emitted = Vec::new();
    let mut reads = Vec::new();
    loop {
        builder = recover(builder, &arena.index);
        if let Some(pending) = builder.pending_manifest() {
            let sealed = seal_manifest(
                DOMAIN,
                pending.node(),
                pending.position(),
                &mut arena.entropy,
            )
            .unwrap();
            arena
                .objects
                .insert(sealed.object.id(), sealed.object.clone());
            // A published proposal must survive recovery without new entropy.
            builder = recover(builder, &arena.index);
            builder.accept_manifest(sealed).unwrap();
        } else if let Some(boundary) = builder.boundary() {
            let chunk = seal_chunk(
                &arena.index,
                builder.pending_bytes().unwrap(),
                &mut arena.entropy,
            )
            .unwrap();
            arena.objects.insert(chunk.object.id(), chunk.object);
            builder = recover(builder, &arena.index);
            assert_eq!(
                builder.accept_chunk_reference(chunk.descriptor),
                Ok(boundary)
            );
            emitted.push(boundary);
        } else if let Some(binding) = builder.next_object() {
            reads.push(binding);
            if let Some(budget) = read_budget {
                assert!(
                    reads.len() <= budget,
                    "edit expanded beyond its boundary paths"
                );
            }
            builder.supply(&arena.objects[&binding.object_id]).unwrap();
        } else if builder.needs_input() {
            if position == input.len() {
                builder.finish_input();
            } else {
                let end = position.saturating_add(65_537).min(input.len());
                position += builder.push(&input[position..end]).unwrap();
            }
        } else {
            assert!(builder.root().is_some());
            break;
        }
    }
    assert_eq!(position, input.len());
    assert!(builder.is_input_finished());
    assert_eq!(builder.replacement_length(), input.len() as u64);
    assert_eq!(
        builder.processed_length(),
        emitted.iter().map(|b| b.length).sum::<u64>()
    );
    let rewritten = builder.rewritten_range().unwrap();
    builder.finish_input();
    assert_eq!(builder.push(b"late"), Err(ObjectError::InputFinished));
    (builder.into_root().unwrap(), rewritten, emitted, reads)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn integrated_byte_edits_recover_all_io_and_publication_boundaries_without_a_second_chunking_path()
{
    let mut arena = Arena::new();
    let original = b"a\0b\xffcd";
    let (source, _, _) = editing::import(&mut arena, original);
    for (range, input) in [
        (0..0, &b""[..]),
        (1..4, b"\0\xff"),
        (0..6, b""),
        (6..6, b"xyz"),
    ] {
        let mut expected = original.to_vec();
        expected.splice(
            usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap(),
            input.iter().copied(),
        );
        let (root, _, _, _) = construct(&mut arena, Arc::clone(&source), range, input, None);
        assert_eq!(arena.bytes(&root, 0..root.content_length()), expected);
        arena.validate(&root);
    }
    let empty = arena.leaf(0, 0);
    let (root, _, _, _) = construct(&mut arena, empty, 0..0, b"\0\xff", None);
    assert_eq!(arena.bytes(&root, 0..2), b"\0\xff");

    let mut state = 0x1234_5678_u32;
    let original: Vec<_> = (0..4 * 1024 * 1024 + 1)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    let (source, old_cuts, old_ids) = editing::import(&mut arena, &original);
    assert!(old_cuts.len() >= 3);
    let range = old_cuts[1].offset..old_cuts[2].offset + 1;
    let missing = arena.objects.remove(&old_ids[1]).unwrap();
    let mut expected = original;
    expected.splice(
        usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap(),
        [0, 0xff],
    );
    let (root, rewritten, emitted, reads) = construct(&mut arena, source, range, &[0, 0xff], None);
    assert!(!reads.iter().any(|b| b.object_id == old_ids[1]));
    arena.objects.insert(missing.id(), missing);
    assert_eq!(arena.bytes(&root, 0..root.content_length()), expected);
    let mut actual: Vec<_> = old_cuts
        .iter()
        .filter(|b| b.offset < rewritten.start)
        .copied()
        .collect();
    actual.extend(emitted.iter().map(|b| ChunkBoundary {
        offset: rewritten.start + b.offset,
        length: b.length,
    }));
    actual.extend(
        old_cuts
            .iter()
            .filter(|b| b.offset >= rewritten.end)
            .map(|b| ChunkBoundary {
                offset: rewritten.start + emitted.iter().map(|b| b.length).sum::<u64>() + b.offset
                    - rewritten.end,
                length: b.length,
            }),
    );
    assert_eq!(actual, editing::cuts(&arena.index, &expected));
    arena.validate(&root);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn integrated_edits_at_two_to_the_sixty_third_byte_only_read_boundary_paths() {
    let mut arena = Arena::new();
    let source = arena.tree(8, 128, 128, b'x');
    let length = source.content_length();
    let (root, rewritten, emitted, reads) = construct(
        &mut arena,
        Arc::clone(&source),
        length - 1..length - 1,
        b"\0\xff",
        // Fail while reading, not after a regressed whole-file traversal.
        Some(12 * (usize::try_from(source.height()).unwrap() + 1)),
    );
    assert_eq!(rewritten, length - 2..length);
    assert_eq!(emitted.iter().map(|b| b.length).sum::<u64>(), 4);
    assert_eq!(
        reads
            .iter()
            .filter(|b| b.kind == CipherKind::DataChunk)
            .count(),
        2
    );
    assert!(reads.len() as u64 <= 12 * (source.height() + 1));
    assert_eq!(root.content_length(), length + 2);
    assert_eq!(arena.bytes(&root, length - 3..length + 2), b"xx\0\xffx");
    arena.validate(&root);
}
