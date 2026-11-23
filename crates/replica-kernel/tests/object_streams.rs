#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
use std::collections::BTreeMap;

use protocol_crypto::{CryptoError, DomainIndexKey, EntropySource, EntropyUnavailable};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, ObjectId};
use replica_kernel::objects::*;
use zeroize::Zeroizing;

#[path = "object_streams/checkpoints.rs"]
mod checkpoints;

const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0x42; 32]);

struct Entropy(u64);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"object-stream-test-entropy");
        hasher.update(&self.0.to_be_bytes());
        output.copy_from_slice(hasher.finalize().as_bytes());
        self.0 += 1;
        Ok(())
    }
}

struct FailingEntropy;
impl EntropySource for FailingEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(0xaa);
        Err(EntropyUnavailable)
    }
}

fn index() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x31; 32])
}

fn copy_private<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

fn fixture() -> Vec<u8> {
    let mut state = 0x1234_5678_u32;
    (0..11 * 1024 * 1024 + 1)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn boundaries(data: &[u8], packets: &[usize]) -> Vec<ChunkBoundary> {
    let key = index();
    let mut chunker = FileChunker::new(&key);
    assert_eq!(chunker.domain(), DOMAIN);
    assert!(!chunker.is_complete());
    assert_eq!(chunker.push(&[]), Ok(0));
    let mut result = Vec::new();
    let mut cursor = 0;
    let mut packet = 0;
    while cursor < data.len() {
        let end = cursor
            .saturating_add(packets[packet % packets.len()])
            .min(data.len());
        while cursor < end {
            cursor += chunker.push(&data[cursor..end]).unwrap();
            if let Some(boundary) = chunker.boundary() {
                let expected = &data[usize::try_from(boundary.offset).unwrap()
                    ..usize::try_from(boundary.offset + boundary.length).unwrap()];
                assert_eq!(chunker.pending_bytes().unwrap(), expected);
                assert_eq!(chunker.push(&[]), Err(ObjectError::PendingOutput));
                assert_eq!(chunker.pending_bytes().unwrap(), expected);
                result.push(chunker.consume_chunk().unwrap());
            }
        }
        assert_eq!(chunker.received_length(), cursor as u64);
        packet += 1;
    }
    chunker.finish_input();
    let pending = chunker.boundary();
    chunker.finish_input();
    assert_eq!(chunker.boundary(), pending);
    assert_eq!(chunker.push(b"late"), Err(ObjectError::InputFinished));
    while let Some(boundary) = chunker.boundary() {
        assert_eq!(
            chunker.pending_bytes().unwrap(),
            &data[usize::try_from(boundary.offset).unwrap()
                ..usize::try_from(boundary.offset + boundary.length).unwrap()]
        );
        result.push(chunker.consume_chunk().unwrap());
    }
    assert!(chunker.is_complete());
    assert_eq!(chunker.consume_chunk(), Err(ObjectError::NoPendingOutput));
    assert_eq!(chunker.received_length(), data.len() as u64);
    result
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn seeded_v2020_boundaries_match_scalar_vectors_independently_of_input_read_sizes() {
    // Independent byte-at-a-time Gear scan, big-endian keyed seed, Level 2.
    let expected = [
        1_343_860, 1_646_297, 1_229_605, 1_321_368, 859_897, 1_100_610, 1_204_201, 1_578_717,
        1_249_782,
    ];
    let data = fixture();
    for packets in [
        &[usize::MAX][..],
        &[65_537][..],
        &[
            1,
            3,
            257,
            65_537,
            2 * usize::try_from(MAX_CHUNK_BYTES).unwrap(),
        ][..],
    ] {
        let chunks = boundaries(&data, packets);
        assert_eq!(
            chunks.iter().map(|chunk| chunk.length).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(chunks[0].offset, 0);
        for pair in chunks.windows(2) {
            assert_eq!(pair[0].offset + pair[0].length, pair[1].offset);
        }
        assert_eq!(
            chunks.last().unwrap().offset + chunks.last().unwrap().length,
            data.len() as u64
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn short_reads_empty_files_maximum_windows_and_entropy_failures_preserve_exact_pending_bytes() {
    assert!(boundaries(&[], &[1]).is_empty());
    assert_eq!(
        boundaries(&[0xff], &[1]),
        [ChunkBoundary {
            offset: 0,
            length: 1
        }]
    );
    let max_chunk = usize::try_from(MAX_CHUNK_BYTES).unwrap();
    let short = vec![0; usize::try_from(MIN_CHUNK_BYTES).unwrap() - 1];
    assert_eq!(boundaries(&short, &[1]).len(), 1);
    let constant = vec![0; 2 * max_chunk + 1];
    let chunks = boundaries(&constant, &[3, max_chunk]);
    assert_eq!(
        chunks.iter().map(|chunk| chunk.length).sum::<u64>(),
        constant.len() as u64
    );
    assert!(chunks.iter().all(|chunk| chunk.length <= MAX_CHUNK_BYTES));
    assert!(
        chunks[..chunks.len() - 1]
            .iter()
            .all(|chunk| chunk.length >= MIN_CHUNK_BYTES)
    );

    let key = index();
    let mut chunker = FileChunker::new(&key);
    chunker.push(&[0, 255, 7]).unwrap();
    assert!(chunker.pending_bytes().is_none());
    chunker.finish_input();
    assert!(matches!(
        seal_chunk(&key, chunker.pending_bytes().unwrap(), &mut FailingEntropy),
        Err(ObjectError::Crypto(CryptoError::EntropyUnavailable))
    ));
    assert_eq!(chunker.pending_bytes(), Some(&[0, 255, 7][..]));
    let sealed = seal_chunk(&key, chunker.pending_bytes().unwrap(), &mut Entropy(0)).unwrap();
    assert_eq!(
        open_chunk(&sealed.object, &sealed.descriptor, &key)
            .unwrap()
            .as_bytes(),
        &[0, 255, 7]
    );
    assert_eq!(chunker.consume_chunk().unwrap().length, 3);
    assert!(chunker.is_complete());
}

fn accept_pending(
    builder: &mut ManifestBuilder,
    objects: &mut BTreeMap<ObjectId, CipherObjectV1>,
    entropy: &mut Entropy,
) {
    while let Some(pending) = builder.pending_manifest() {
        let sealed = seal_manifest(DOMAIN, pending.node(), pending.position(), entropy).unwrap();
        objects.insert(sealed.object.id(), sealed.object.clone());
        builder.accept_manifest(sealed).unwrap();
    }
}

fn validate(
    root: ManifestDescriptor,
    key: &DomainIndexKey,
    objects: &BTreeMap<ObjectId, CipherObjectV1>,
) -> ValidatedFileBody {
    let mut validation = FileBodyValidation::new(root, key).unwrap();
    let mut supplies = 0;
    while let Some(expected) = validation.next_object() {
        validation.supply(&objects[&expected.object_id]).unwrap();
        supplies += 1;
    }
    let proof = validation.finish().unwrap();
    assert_eq!(supplies, proof.validated_contexts());
    proof
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_tree_balances_both_leaf_and_internal_tails_without_rewriting_published_nodes() {
    let key = index();
    for count in [
        0, 1, 63, 64, 128, 129, 191, 192, 193, 255, 256, 257, 16_385, 24_577,
    ] {
        let mut entropy = Entropy(0);
        let chunk = seal_chunk(&key, b"x", &mut entropy).unwrap();
        let mut objects = BTreeMap::from([(chunk.object.id(), chunk.object)]);
        let mut builder = ManifestBuilder::new(DOMAIN);
        for _ in 0..count {
            builder.push_chunk(copy_private(&chunk.descriptor)).unwrap();
            accept_pending(&mut builder, &mut objects, &mut entropy);
        }
        assert_eq!(builder.content_length(), count as u64);
        assert!(builder.root().is_none());
        builder.finish_input();
        builder.finish_input();
        accept_pending(&mut builder, &mut objects, &mut entropy);
        let root = builder.into_root().unwrap();
        assert_eq!(root.content_length(), count as u64);
        assert_eq!(
            root.height(),
            if count <= 128 {
                0
            } else if count <= 16_384 {
                1
            } else {
                2
            }
        );
        if [129, 191, 193, 256].contains(&count) {
            let node = open_manifest(
                &objects[&root.binding().object_id],
                &root,
                ManifestPosition::Root,
            )
            .unwrap();
            let ManifestNode::Branch(children) = node.node() else {
                panic!("expected a root branch")
            };
            let lengths: Vec<_> = children
                .iter()
                .map(ManifestDescriptor::content_length)
                .collect();
            assert_eq!(
                lengths,
                match count {
                    129 => vec![65, 64],
                    191 => vec![96, 95],
                    193 => vec![128, 65],
                    _ => vec![128, 128],
                }
            );
        }
        let proof = validate(root, &key, &objects);
        assert_eq!(proof.root().content_length(), count as u64);
        // An empty file has no data-block reference, even if the fixture's
        // unreferenced data object happens to be in the repository.
        assert_eq!(
            proof.validated_contexts(),
            objects.len() as u64 - u64::from(count == 0)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn failed_or_substituted_preparations_do_not_replace_pending_nodes_or_bypass_backpressure() {
    let key = index();
    let mut entropy = Entropy(0);
    let chunk = seal_chunk(&key, b"x", &mut entropy).unwrap();
    let other = seal_chunk(&key, b"y", &mut entropy).unwrap();
    let mut builder = ManifestBuilder::new(DOMAIN);
    for _ in 0..192 {
        builder.push_chunk(copy_private(&chunk.descriptor)).unwrap();
    }
    let expected = Zeroizing::new(
        builder
            .pending_manifest()
            .unwrap()
            .node()
            .to_canonical_bytes(),
    );
    assert_eq!(
        builder.push_chunk(copy_private(&chunk.descriptor)),
        Err(ObjectError::PendingOutput)
    );
    let replacement =
        ManifestNode::Leaf((0..128).map(|_| copy_private(&other.descriptor)).collect());
    let wrong = seal_manifest(DOMAIN, &replacement, ManifestPosition::Child, &mut entropy).unwrap();
    assert_eq!(
        builder.accept_manifest(wrong),
        Err(ObjectError::PreparationMismatch)
    );
    let pending = builder.pending_manifest().unwrap();
    assert!(matches!(
        seal_manifest(
            DOMAIN,
            pending.node(),
            pending.position(),
            &mut FailingEntropy
        ),
        Err(ObjectError::Crypto(CryptoError::EntropyUnavailable))
    ));
    assert_eq!(
        *expected,
        builder
            .pending_manifest()
            .unwrap()
            .node()
            .to_canonical_bytes()
    );
    builder.finish_input();
    assert_eq!(
        builder.push_chunk(copy_private(&chunk.descriptor)),
        Err(ObjectError::InputFinished)
    );
    let mut objects = BTreeMap::from([(chunk.object.id(), chunk.object)]);
    accept_pending(&mut builder, &mut objects, &mut entropy);
    let root = builder.into_root().unwrap();
    assert_eq!(validate(root, &key, &objects).root().content_length(), 192);
    assert!(matches!(
        ManifestBuilder::new(DOMAIN).into_root(),
        Err(ObjectError::IncompleteBuild)
    ));

    let other_key = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0x43; 32]), [0x31; 32]);
    let wrong = seal_chunk(&other_key, b"x", &mut entropy).unwrap();
    let mut builder = ManifestBuilder::new(DOMAIN);
    assert_eq!(
        builder.push_chunk(wrong.descriptor),
        Err(ObjectError::WrongDomain)
    );
    assert_eq!(builder.content_length(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn streaming_bytes_seal_into_one_manifest_path_and_validate_against_actual_objects() {
    let data = fixture();
    let key = index();
    let mut entropy = Entropy(0);
    let mut chunker = FileChunker::new(&key);
    let mut builder = ManifestBuilder::new(DOMAIN);
    let mut objects = BTreeMap::new();
    let mut offset = 0;
    loop {
        if offset < data.len() {
            let end = offset.saturating_add(65_537).min(data.len());
            offset += chunker.push(&data[offset..end]).unwrap();
        } else {
            chunker.finish_input();
        }
        if let Some(bytes) = chunker.pending_bytes() {
            let chunk = seal_chunk(&key, bytes, &mut entropy).unwrap();
            objects.insert(chunk.object.id(), chunk.object);
            builder.push_chunk(chunk.descriptor).unwrap();
            accept_pending(&mut builder, &mut objects, &mut entropy);
            chunker.consume_chunk().unwrap();
        }
        if chunker.is_complete() {
            break;
        }
    }
    builder.finish_input();
    accept_pending(&mut builder, &mut objects, &mut entropy);
    let root = builder.into_root().unwrap();
    assert_eq!(objects.len(), 10);
    assert_eq!(
        validate(root, &key, &objects).root().content_length(),
        data.len() as u64
    );
}
