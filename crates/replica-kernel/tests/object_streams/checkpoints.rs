use protocol_types::codec::{Encoder, SchemaVersion};

use super::*;

fn resume_chunker(chunker: FileChunker, key: &DomainIndexKey) -> FileChunker {
    let bytes = Zeroizing::new(chunker.checkpoint().to_canonical_bytes());
    assert!(bytes.len() <= usize::try_from(MAX_CHUNK_BYTES).unwrap() + 100);
    let checkpoint = ChunkingCheckpoint::from_canonical_bytes(&bytes).unwrap();
    let resumed = FileChunker::resume(checkpoint, key).unwrap();
    assert_eq!(resumed.received_length(), chunker.received_length());
    assert_eq!(resumed.boundary(), chunker.boundary());
    assert_eq!(resumed.is_complete(), chunker.is_complete());
    assert!(resumed.pending_bytes() == chunker.pending_bytes());
    resumed
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn chunker_checkpoints_preserve_unprocessed_bytes_pending_cuts_and_explicit_eof() {
    let key = index();
    let input = fixture();
    let max_chunk = usize::try_from(MAX_CHUNK_BYTES).unwrap();
    let min_chunk = usize::try_from(MIN_CHUNK_BYTES).unwrap();
    let expected = boundaries(&input, &[max_chunk]);
    let mut chunker = resume_chunker(FileChunker::new(&key), &key);
    let mut cursor = 0;
    let mut cuts = Vec::new();
    let packets = [17, min_chunk + 3, max_chunk];
    let mut packet = 0;
    while cursor < input.len() {
        let end = (cursor + packets[packet % packets.len()]).min(input.len());
        while cursor < end {
            cursor += chunker.push(&input[cursor..end]).unwrap();
            chunker = resume_chunker(chunker, &key);
            if chunker.boundary().is_some() {
                cuts.push(chunker.consume_chunk().unwrap());
                chunker = resume_chunker(chunker, &key);
            }
        }
        packet += 1;
    }
    chunker.finish_input();
    chunker = resume_chunker(chunker, &key);
    while chunker.boundary().is_some() {
        cuts.push(chunker.consume_chunk().unwrap());
        chunker = resume_chunker(chunker, &key);
    }
    assert!(chunker.is_complete());
    assert_eq!(cuts, expected);
    assert_eq!(chunker.push(b"late"), Err(ObjectError::InputFinished));
    for short in [&b""[..], &b"x"[..], &input[..max_chunk]] {
        let mut chunker = FileChunker::new(&key);
        assert_eq!(chunker.push(short).unwrap(), short.len());
        chunker.finish_input();
        chunker = resume_chunker(chunker, &key);
        let mut consumed = 0;
        while let Some(boundary) = chunker.boundary() {
            consumed += boundary.length;
            chunker.consume_chunk().unwrap();
            chunker = resume_chunker(chunker, &key);
        }
        assert_eq!(consumed, short.len() as u64);
        assert!(chunker.is_complete());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn chunker_checkpoint_rejects_wrong_keys_bad_lengths_and_impossible_progress() {
    let key = index();
    let bytes = Zeroizing::new(FileChunker::new(&key).checkpoint().to_canonical_bytes());
    let wrong_key = DomainIndexKey::from_bytes(DOMAIN, [0x32; 32]);
    let chunker = FileChunker::new(&key);
    assert!(chunker.matches_index(&key));
    assert!(!chunker.matches_index(&wrong_key));
    assert!(matches!(
        FileChunker::resume(
            ChunkingCheckpoint::from_canonical_bytes(&bytes).unwrap(),
            &wrong_key
        ),
        Err(ObjectError::FingerprintMismatch)
    ));
    let foreign_key =
        DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0x43; 32]), [0x31; 32]);
    assert!(!chunker.matches_index(&foreign_key));
    assert!(matches!(
        FileChunker::resume(
            ChunkingCheckpoint::from_canonical_bytes(&bytes).unwrap(),
            &foreign_key
        ),
        Err(ObjectError::WrongDomain)
    ));
    for end in 0..bytes.len() {
        assert!(ChunkingCheckpoint::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut unknown = Zeroizing::new(bytes.to_vec());
    unknown[1] = 2;
    assert!(ChunkingCheckpoint::from_canonical_bytes(&unknown).is_err());
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(ChunkingCheckpoint::from_canonical_bytes(&trailing).is_err());

    let oversized = vec![0; usize::try_from(MAX_CHUNK_BYTES).unwrap() + 1];
    for (processed, eof, buffer) in [
        (1, 0, &b""[..]),
        (0, 2, &b""[..]),
        (u64::MAX, 1, &b"x"[..]),
        (0, 0, &oversized[..]),
    ] {
        let mut encoder = Encoder::default();
        encoder.array(6);
        SchemaVersion.encode(&mut encoder);
        DOMAIN.encode(&mut encoder);
        key.fingerprint(&[]).encode(&mut encoder);
        encoder.unsigned(processed);
        encoder.unsigned(eof);
        encoder.bytes(buffer);
        assert!(
            ChunkingCheckpoint::from_canonical_bytes(&Zeroizing::new(encoder.into_bytes()))
                .is_err()
        );
    }
}

fn accept_checkpointed(
    builder: &mut ManifestBuilder,
    objects: &mut BTreeMap<ObjectId, CipherObjectV1>,
    entropy: &mut Entropy,
    resume: bool,
) {
    while builder.pending_manifest().is_some() {
        if resume {
            *builder = copy_private(builder);
        }
        let pending = builder.pending_manifest().unwrap();
        let sealed = seal_manifest(DOMAIN, pending.node(), pending.position(), entropy).unwrap();
        objects.insert(sealed.object.id(), sealed.object.clone());
        builder.accept_manifest(sealed).unwrap();
        if resume {
            *builder = copy_private(builder);
        }
    }
}

fn checkpointed_tree(
    count: usize,
    resume: bool,
) -> (ManifestDescriptor, BTreeMap<ObjectId, CipherObjectV1>) {
    let mut entropy = Entropy(0);
    let chunk = seal_chunk(&index(), b"x", &mut entropy).unwrap();
    let mut objects = BTreeMap::from([(chunk.object.id(), chunk.object)]);
    let mut builder = ManifestBuilder::new(DOMAIN);
    if resume {
        builder = copy_private(&builder);
    }
    for accepted in 1..=count {
        builder.push_chunk(copy_private(&chunk.descriptor)).unwrap();
        if resume
            && [
                1, 63, 64, 127, 128, 129, 191, 192, 193, 16_384, 24_576, 24_577,
            ]
            .contains(&accepted)
        {
            builder = copy_private(&builder);
        }
        accept_checkpointed(&mut builder, &mut objects, &mut entropy, resume);
    }
    builder.finish_input();
    if resume {
        builder = copy_private(&builder);
    }
    accept_checkpointed(&mut builder, &mut objects, &mut entropy, resume);
    if resume {
        builder = copy_private(&builder);
    }
    (builder.into_root().unwrap(), objects)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn builder_checkpoints_resume_all_frontier_and_proposal_roles_without_rebuilding_history() {
    for count in [0, 1, 129, 193, 24_577] {
        let (expected_root, expected_objects) = checkpointed_tree(count, false);
        let (root, objects) = checkpointed_tree(count, true);
        assert!(
            Zeroizing::new(root.to_canonical_bytes())
                == Zeroizing::new(expected_root.to_canonical_bytes())
        );
        assert_eq!(objects, expected_objects);
        let proof = validate(root, &index(), &objects);
        assert_eq!(proof.root().content_length(), count as u64);
    }
}
