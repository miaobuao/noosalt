use super::*;
use replica_kernel::objects::{
    ChunkBoundary, EditChunkingCheckpoint, FileChunker, FileEditChunker, MAX_CHUNK_BYTES,
    ManifestBuilder, RechunkedRange,
};

fn recover<'a>(edit: FileEditChunker<'a>, index: &'a DomainIndexKey) -> FileEditChunker<'a> {
    let request = edit.next_object();
    let boundary = edit.boundary();
    let pending = edit.pending_bytes().map(blake3::hash);
    let input = edit.needs_input();
    let result = edit
        .result()
        .map(|r| (r.source_range(), r.content_length()));
    let state = edit.into_checkpoint();
    let range = state.range();
    let length = state.replacement_length();
    let eof = state.is_input_finished();
    let source = Zeroizing::new(state.source().to_canonical_bytes());
    let bytes = Zeroizing::new(state.to_canonical_bytes());
    let restored = EditChunkingCheckpoint::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(*Zeroizing::new(restored.to_canonical_bytes()), *bytes);
    let edit = FileEditChunker::resume(restored, index).unwrap();
    assert_eq!(edit.next_object(), request);
    assert_eq!(edit.boundary(), boundary);
    assert_eq!(edit.pending_bytes().map(blake3::hash), pending);
    assert_eq!(edit.needs_input(), input);
    assert_eq!(
        edit.result()
            .map(|r| (r.source_range(), r.content_length())),
        result
    );
    assert_eq!(edit.range(), range);
    assert_eq!(edit.replacement_length(), length);
    assert_eq!(edit.is_input_finished(), eof);
    assert_eq!(*Zeroizing::new(edit.source().to_canonical_bytes()), *source);
    edit
}

fn build(arena: &mut Arena, chunks: Vec<ChunkDescriptor>) -> Arc<ManifestDescriptor> {
    fn accept(arena: &mut Arena, builder: &mut ManifestBuilder) {
        while let Some(pending) = builder.pending_manifest() {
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
            builder.accept_manifest(sealed).unwrap();
        }
    }
    let mut builder = ManifestBuilder::new(DOMAIN);
    for chunk in chunks {
        builder.push_chunk(chunk).unwrap();
        accept(arena, &mut builder);
    }
    builder.finish_input();
    accept(arena, &mut builder);
    Arc::new(builder.into_root().unwrap())
}

pub(super) fn cuts(index: &DomainIndexKey, data: &[u8]) -> Vec<ChunkBoundary> {
    let mut chunker = FileChunker::new(index);
    let mut position = 0;
    let mut boundaries = Vec::new();
    loop {
        if let Some(boundary) = chunker.boundary() {
            boundaries.push(boundary);
            chunker.consume_chunk().unwrap();
        } else if position < data.len() {
            position += chunker.push(&data[position..]).unwrap();
        } else if !chunker.is_input_finished() {
            chunker.finish_input();
        } else {
            assert!(chunker.is_complete());
            return boundaries;
        }
    }
}

pub(super) fn import(
    arena: &mut Arena,
    data: &[u8],
) -> (Arc<ManifestDescriptor>, Vec<ChunkBoundary>, Vec<ObjectId>) {
    let boundaries = cuts(&arena.index, data);
    let chunks: Vec<_> = boundaries
        .iter()
        .map(|boundary| {
            arena.chunk(
                &data[usize::try_from(boundary.offset).unwrap()
                    ..usize::try_from(boundary.offset + boundary.length).unwrap()],
            )
        })
        .collect();
    let ids = chunks
        .iter()
        .map(|chunk| chunk.binding().object_id)
        .collect();
    (build(arena, chunks), boundaries, ids)
}

fn edit(
    arena: &mut Arena,
    source: Arc<ManifestDescriptor>,
    range: Range<u64>,
    input: &[u8],
    packets: &[usize],
) -> (
    Arc<ManifestDescriptor>,
    RechunkedRange,
    Vec<ChunkBoundary>,
    Vec<ObjectId>,
) {
    let mut edit = FileEditChunker::new(Arc::clone(&source), &arena.index, range.clone()).unwrap();
    assert_eq!(edit.range(), range);
    assert!(Arc::ptr_eq(edit.source(), &source));
    if input.is_empty() {
        edit.finish_input();
    }
    let mut position = 0;
    let mut packet = 0;
    let mut chunks = Vec::new();
    let mut boundaries = Vec::new();
    let mut reads = Vec::new();
    loop {
        edit = recover(edit, &arena.index);
        if let Some(boundary) = edit.boundary() {
            let sealed = seal_chunk(
                &arena.index,
                edit.pending_bytes().unwrap(),
                &mut arena.entropy,
            )
            .unwrap();
            chunks.push(sealed.descriptor);
            arena.objects.insert(sealed.object.id(), sealed.object);
            boundaries.push(edit.consume_chunk().unwrap());
            assert_eq!(boundaries.last(), Some(&boundary));
        } else if let Some(binding) = edit.next_object() {
            reads.push(binding.object_id);
            edit.supply(&arena.objects[&binding.object_id]).unwrap();
        } else if edit.needs_input() {
            if position == input.len() {
                edit.finish_input();
            } else {
                let end = position
                    .saturating_add(packets[packet % packets.len()])
                    .min(input.len());
                let accepted = edit.push(&input[position..end]).unwrap();
                assert!(accepted > 0);
                position += accepted;
                packet += 1;
                assert_eq!(edit.replacement_length(), position as u64);
            }
        } else {
            assert!(edit.result().is_some());
            break;
        }
    }
    assert!(edit.is_input_finished());
    assert_eq!(position, input.len());
    let before = edit.result().unwrap().source_range();
    edit.finish_input();
    assert_eq!(edit.result().unwrap().source_range(), before);
    assert_eq!(edit.push(b"late"), Err(ObjectError::InputFinished));
    assert_eq!(edit.consume_chunk(), Err(ObjectError::NoPendingOutput));
    assert_eq!(
        edit.supply(&arena.objects[&source.binding().object_id]),
        Err(ObjectError::ValidationComplete)
    );
    let result = edit.into_result().unwrap();
    assert_eq!(
        result.content_length(),
        boundaries
            .iter()
            .map(|boundary| boundary.length)
            .sum::<u64>()
    );
    let rewritten = build(arena, chunks);
    let (root, _, _) = replacing::replace(arena, source, result.source_range(), rewritten, false);
    (root, result, boundaries, reads)
}

fn compare(
    arena: &Arena,
    root: &Arc<ManifestDescriptor>,
    result: &RechunkedRange,
    emitted: &[ChunkBoundary],
    old_cuts: &[ChunkBoundary],
    expected: &[u8],
) {
    assert_eq!(arena.bytes(root, 0..root.content_length()), expected);
    let range = result.source_range();
    let mut actual: Vec<_> = old_cuts
        .iter()
        .filter(|boundary| boundary.offset < range.start)
        .copied()
        .collect();
    actual.extend(emitted.iter().map(|boundary| ChunkBoundary {
        offset: range.start + boundary.offset,
        length: boundary.length,
    }));
    actual.extend(
        old_cuts
            .iter()
            .filter(|boundary| boundary.offset >= range.end)
            .map(|boundary| ChunkBoundary {
                offset: range.start + result.content_length() + (boundary.offset - range.end),
                length: boundary.length,
            }),
    );
    assert_eq!(actual, cuts(&arena.index, expected));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn arbitrary_binary_edits_include_empty_input_full_deletion_and_original_eof() {
    let mut arena = Arena::new();
    let original = b"a\0b\xffcd";
    let (source, old_cuts, _) = import(&mut arena, original);
    for (range, input) in [
        (0..0, &b""[..]),
        (0..0, b"\xff"),
        (1..4, b"\0\xff"),
        (0..6, b""),
        (6..6, b"\0"),
        (5..6, b"xyz"),
    ] {
        let mut expected = original.to_vec();
        expected.splice(
            usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap(),
            input.iter().copied(),
        );
        let (root, result, emitted, _) =
            edit(&mut arena, Arc::clone(&source), range, input, &[1, 3]);
        compare(&arena, &root, &result, &emitted, &old_cuts, &expected);
    }
    let (empty, old_cuts, _) = import(&mut arena, b"");
    for input in [&b""[..], b"\0\xff"] {
        let (root, result, emitted, _) = edit(&mut arena, Arc::clone(&empty), 0..0, input, &[1]);
        compare(&arena, &root, &result, &emitted, &old_cuts, input);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resynchronized_edits_match_full_reimport_without_reading_deleted_interiors_or_the_untouched_tail()
 {
    let mut state = 0x1234_5678_u32;
    let original: Vec<_> = (0..8 * 1024 * 1024 + 1)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    let mut arena = Arena::new();
    let (source, old_cuts, old_ids) = import(&mut arena, &original);
    assert!(old_cuts.len() >= 6);
    let deletion_end = old_cuts[old_cuts.len() - 3].offset + 19;
    let length = original.len() as u64;
    for (range, input) in [
        (17..18, &b"\0\xff"[..]),
        (old_cuts[1].offset..deletion_end, b"x"),
        (length..length, b"\xff\0append"),
    ] {
        let mut expected = original.clone();
        expected.splice(
            usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap(),
            input.iter().copied(),
        );
        let absent = if range.start == 17 {
            &old_ids[old_ids.len() - 1..]
        } else if range.start == length {
            &old_ids[0..0]
        } else {
            &old_ids[1..old_ids.len() - 3]
        };
        let missing: Vec<_> = absent
            .iter()
            .map(|id| (*id, arena.objects.remove(id).unwrap()))
            .collect();
        let (root, result, emitted, reads) = edit(
            &mut arena,
            Arc::clone(&source),
            range.clone(),
            input,
            &[1, 65_537],
        );
        arena.objects.extend(missing);
        compare(&arena, &root, &result, &emitted, &old_cuts, &expected);
        if range.start == 17 {
            assert!(result.source_range().end < length);
            assert!(!reads.contains(old_ids.last().unwrap()));
        } else if range.start == length {
            assert_eq!(result.source_range().start, old_cuts.last().unwrap().offset);
            assert_eq!(reads.iter().filter(|id| old_ids.contains(id)).count(), 1);
        } else {
            assert_eq!(result.source_range().start, old_cuts[0].offset);
            for id in &old_ids[1..old_ids.len() - 3] {
                assert!(!reads.contains(id));
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn byte_edits_keep_u64_source_offsets_without_materializing_the_logical_file() {
    let mut arena = Arena::new();
    let source = arena.tree(8, 128, 128, b'x');
    let length = source.content_length();
    assert_eq!(length, 1_u64 << 63);
    let (root, result, _, reads) = edit(
        &mut arena,
        Arc::clone(&source),
        length - 1..length - 1,
        b"\0\xff",
        &[1],
    );
    assert_eq!(result.source_range(), length - 2..length);
    assert_eq!(result.content_length(), 4);
    assert_eq!(reads.len(), 20);
    assert_eq!(root.content_length(), length + 2);
    assert_eq!(arena.bytes(&root, length - 3..length + 2), b"xx\0\xffx");
    arena.validate(&root);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn failed_authentication_overflow_and_publication_preparation_preserve_the_pending_edit() {
    use protocol_crypto::CryptoError;

    let mut arena = Arena::new();
    let (source, _, _) = import(&mut arena, b"secret\0binary\xff");
    let mut edit = FileEditChunker::new(Arc::clone(&source), &arena.index, 2..3).unwrap();
    assert_eq!(edit.push(b"early"), Err(ObjectError::IncompleteRead));
    let binding = edit.next_object().unwrap();
    edit.supply(&arena.objects[&binding.object_id]).unwrap();
    let binding = edit.next_object().unwrap();
    assert_eq!(binding.kind, CipherKind::DataChunk);
    let mut damaged = arena.objects[&binding.object_id].clone();
    *damaged.ciphertext.last_mut().unwrap() ^= 1;
    for _ in 0..2 {
        edit = recover(edit, &arena.index);
        assert!(edit.supply(&damaged).is_err());
        assert_eq!(edit.next_object(), Some(binding));
        assert_eq!(edit.replacement_length(), 0);
        assert!(edit.pending_bytes().is_none());
        assert!(!edit.needs_input());
    }
    edit.supply(&arena.objects[&binding.object_id]).unwrap();
    assert!(edit.needs_input());
    assert_eq!(
        edit.supply(&arena.objects[&binding.object_id]),
        Err(ObjectError::InputRequired)
    );
    assert_eq!(edit.push(b"\xff"), Ok(1));
    assert!(matches!(
        edit.into_result(),
        Err(ObjectError::IncompleteBuild)
    ));

    let wrong_index = DomainIndexKey::from_bytes(DOMAIN, [99; 32]);
    let mut edit = FileEditChunker::new(Arc::clone(&source), &wrong_index, 2..3).unwrap();
    let binding = edit.next_object().unwrap();
    edit.supply(&arena.objects[&binding.object_id]).unwrap();
    let binding = edit.next_object().unwrap();
    assert_eq!(
        edit.supply(&arena.objects[&binding.object_id]),
        Err(ObjectError::FingerprintMismatch)
    );
    assert_eq!(edit.next_object(), Some(binding));
    let foreign = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([99; 32]), [2; 32]);
    assert!(matches!(
        FileEditChunker::new(Arc::clone(&source), &foreign, 0..1),
        Err(ObjectError::WrongDomain)
    ));
    assert!(matches!(
        FileEditChunker::new(Arc::clone(&source), &arena.index, 0..u64::MAX),
        Err(ObjectError::InvalidRange)
    ));
    let impossible = ManifestDescriptor::new(
        source.binding(),
        ObjectKey::from_bytes(*source.key().expose_secret()),
        0,
        u64::MAX,
    )
    .unwrap();
    let mut edit = FileEditChunker::new(impossible, &arena.index, 0..0).unwrap();
    assert_eq!(edit.push(b"x"), Err(ObjectError::LengthOverflow));
    assert_eq!(edit.replacement_length(), 0);
    assert!(edit.needs_input());
    assert!(edit.boundary().is_none());

    struct NoEntropy;
    impl EntropySource for NoEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(0xaa);
            Err(EntropyUnavailable)
        }
    }
    let empty = arena.leaf(0, 0);
    let mut edit = FileEditChunker::new(Arc::clone(&empty), &arena.index, 0..0).unwrap();
    let input = vec![0xff; usize::try_from(MAX_CHUNK_BYTES).unwrap()];
    assert_eq!(edit.push(&input), Ok(input.len()));
    let boundary = edit.boundary().unwrap();
    let fingerprint = blake3::hash(edit.pending_bytes().unwrap());
    assert_eq!(edit.push(b"late"), Err(ObjectError::PendingOutput));
    assert_eq!(
        edit.supply(&arena.objects[&empty.binding().object_id]),
        Err(ObjectError::PendingOutput)
    );
    assert!(matches!(
        seal_chunk(&arena.index, edit.pending_bytes().unwrap(), &mut NoEntropy),
        Err(ObjectError::Crypto(CryptoError::EntropyUnavailable))
    ));
    edit = recover(edit, &arena.index);
    assert_eq!(edit.boundary(), Some(boundary));
    assert_eq!(blake3::hash(edit.pending_bytes().unwrap()), fingerprint);
    edit.finish_input();
    assert_eq!(edit.boundary(), Some(boundary));
    let mut emitted = 0;
    while let Some(boundary) = edit.boundary() {
        emitted += boundary.length;
        edit.consume_chunk().unwrap();
    }
    assert_eq!(emitted, MAX_CHUNK_BYTES);
    assert_eq!(edit.result().unwrap().source_range(), 0..0);
    assert_eq!(edit.result().unwrap().content_length(), MAX_CHUNK_BYTES);
}
