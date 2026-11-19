use std::collections::BTreeMap;
use std::ops::Range;

use protocol_crypto::{CryptoError, DomainIndexKey, EntropySource, EntropyUnavailable};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, ObjectId};
use replica_kernel::files::FileContentRef;
use replica_kernel::objects::{
    ChunkDescriptor, FileRangeReader, ManifestDescriptor, ManifestNode, ManifestPosition,
    ObjectError, RangeReadCheckpoint, seal_chunk, seal_manifest,
};
use zeroize::Zeroizing;

const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([1; 32]);

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

struct Fixture {
    index: DomainIndexKey,
    content: FileContentRef,
    objects: BTreeMap<ObjectId, CipherObjectV1>,
    chunks: Vec<ObjectId>,
}

fn fixture(parts: &[&[u8]]) -> Fixture {
    let index = DomainIndexKey::from_bytes(DOMAIN, [2; 32]);
    let mut entropy = Entropy(10);
    let mut objects = BTreeMap::new();
    let mut chunks = Vec::new();
    let mut descriptors = Vec::new();
    for part in parts {
        let chunk = seal_chunk(&index, part, &mut entropy).unwrap();
        chunks.push(chunk.object.id());
        objects.insert(chunk.object.id(), chunk.object);
        descriptors.push(chunk.descriptor);
    }
    let node = if parts.is_empty() {
        ManifestNode::EmptyRoot
    } else {
        ManifestNode::Leaf(descriptors)
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, &mut entropy).unwrap();
    objects.insert(root.object.id(), root.object);
    Fixture {
        index,
        content: FileContentRef::new(root.descriptor).unwrap(),
        objects,
        chunks,
    }
}

fn read(fixture: &Fixture, range: Range<u64>) -> (Vec<u8>, Vec<ObjectId>) {
    let mut reader = FileRangeReader::new(
        fixture.content.clone().into_root(),
        &fixture.index,
        range.clone(),
    )
    .unwrap();
    assert_eq!(reader.range(), range);
    let mut bytes = Vec::new();
    let mut visited = Vec::new();
    loop {
        let encoded = Zeroizing::new(reader.checkpoint().to_canonical_bytes());
        let recovered = RangeReadCheckpoint::from_canonical_bytes(&encoded).unwrap();
        assert_eq!(*Zeroizing::new(recovered.to_canonical_bytes()), *encoded);
        reader = FileRangeReader::resume(recovered, &fixture.index).unwrap();
        let Some(binding) = reader.next_object() else {
            break;
        };
        visited.push(binding.object_id);
        if let Some(fragment) = reader.supply(&fixture.objects[&binding.object_id]).unwrap() {
            assert_eq!(fragment.offset(), range.start + bytes.len() as u64);
            bytes.extend_from_slice(fragment.as_bytes());
        }
    }
    assert_eq!(reader.position(), range.end);
    reader.finish().unwrap();
    (bytes, visited)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn range_recovery_binds_the_exact_index_and_retries_failed_objects_without_reemitting_fragments() {
    let fixture = fixture(&[b"ab", b"\0\xff", b"xyz"]);
    let mut reader =
        FileRangeReader::new(fixture.content.clone().into_root(), &fixture.index, 1..6).unwrap();
    reader
        .supply(&fixture.objects[&reader.next_object().unwrap().object_id])
        .unwrap();
    let initial = Zeroizing::new(reader.checkpoint().to_canonical_bytes());
    for foreign in [false, true] {
        let index = DomainIndexKey::from_bytes(
            if foreign {
                AccessDomainId::from_bytes([99; 32])
            } else {
                DOMAIN
            },
            [3; 32],
        );
        let state = RangeReadCheckpoint::from_canonical_bytes(&initial).unwrap();
        assert!(
            matches!(FileRangeReader::resume(state, &index), Err(error) if error == if foreign { ObjectError::WrongDomain } else { ObjectError::FingerprintMismatch })
        );
    }
    let binding = reader.next_object().unwrap();
    let mut damaged = fixture.objects[&binding.object_id].clone();
    damaged.ciphertext[0] ^= 1;
    assert!(reader.supply(&damaged).is_err());
    assert_eq!(
        *Zeroizing::new(reader.checkpoint().to_canonical_bytes()),
        *initial
    );
    reader = FileRangeReader::resume(
        RangeReadCheckpoint::from_canonical_bytes(&initial).unwrap(),
        &fixture.index,
    )
    .unwrap();
    let fragment = reader
        .supply(&fixture.objects[&binding.object_id])
        .unwrap()
        .unwrap();
    assert_eq!(fragment.as_bytes(), b"b");
    assert_eq!(fragment.chunk_boundary().offset, 0);
    assert_eq!(fragment.chunk_boundary().length, 2);
    let state = reader.into_checkpoint();
    assert_eq!(state.position(), 2);
    assert_eq!(state.range(), 1..6);
    assert_eq!(
        *Zeroizing::new(state.source().to_canonical_bytes()),
        *Zeroizing::new(fixture.content.root().to_canonical_bytes())
    );
    let mut reader = FileRangeReader::resume(copy_private(&state), &fixture.index).unwrap();
    assert_eq!(reader.next_object().unwrap().object_id, fixture.chunks[1]);
    let mut bytes = Vec::new();
    while let Some(binding) = reader.next_object() {
        if let Some(fragment) = reader.supply(&fixture.objects[&binding.object_id]).unwrap() {
            bytes.extend_from_slice(fragment.as_bytes());
        }
    }
    assert_eq!(bytes, b"\0\xffxy");
    reader.finish().unwrap();
}

fn copy_private<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

fn copy_chunk(descriptor: &ChunkDescriptor) -> ChunkDescriptor {
    ChunkDescriptor::from_canonical_bytes(&Zeroizing::new(descriptor.to_canonical_bytes())).unwrap()
}

fn copy_manifest(descriptor: &ManifestDescriptor) -> ManifestDescriptor {
    ManifestDescriptor::from_canonical_bytes(&Zeroizing::new(descriptor.to_canonical_bytes()))
        .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_binary_byte_range_has_exact_offsets_and_reads_only_intersecting_chunks() {
    let parts: [&[u8]; 3] = [b"\0a", b"\xff", b"bc"];
    let expected = parts.concat();
    let fixture = fixture(&parts);
    for start in 0..=expected.len() {
        for end in start..=expected.len() {
            let (bytes, visited) = read(&fixture, start as u64..end as u64);
            assert_eq!(bytes, expected[start..end]);
            let mut offset = 0;
            let mut selected = Vec::new();
            if start != end {
                selected.push(fixture.content.root_id());
            }
            for (part, id) in parts.iter().zip(&fixture.chunks) {
                if start != end && offset < end && start < offset + part.len() {
                    selected.push(*id);
                }
                offset += part.len();
            }
            assert_eq!(visited, selected);
        }
    }
    let empty = self::fixture(&[]);
    assert_eq!(read(&empty, 0..0), (vec![], vec![]));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn malformed_or_unavailable_unselected_bytes_never_become_a_full_file_claim() {
    let mut fixture = fixture(&[b"first", b"missing"]);
    let missing = fixture.chunks[1];
    fixture.objects.remove(&missing);
    assert_eq!(read(&fixture, 1..4).0, b"irs");
    let mut reader =
        FileRangeReader::new(fixture.content.clone().into_root(), &fixture.index, 0..12).unwrap();
    while let Some(binding) = reader.next_object() {
        let Some(object) = fixture.objects.get(&binding.object_id) else {
            assert_eq!(binding.object_id, missing);
            break;
        };
        reader.supply(object).unwrap();
    }
    assert_eq!(reader.position(), 5);
    assert_eq!(reader.finish(), Err(ObjectError::IncompleteRead));
    for range in [Range { start: 3, end: 2 }, 0..13, u64::MAX..u64::MAX] {
        assert!(matches!(
            FileRangeReader::new(fixture.content.clone().into_root(), &fixture.index, range),
            Err(ObjectError::InvalidRange)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn tampering_outside_the_selection_and_wrong_private_contexts_expose_no_prefix_or_progress() {
    let fixture = fixture(&[b"authenticated whole chunk"]);
    let mut reader =
        FileRangeReader::new(fixture.content.clone().into_root(), &fixture.index, 1..2).unwrap();
    let root = &fixture.objects[&fixture.content.root_id()];
    assert!(reader.supply(root).unwrap().is_none());
    let chunk = &fixture.objects[&fixture.chunks[0]];
    let mut tampered = chunk.clone();
    *tampered.ciphertext.last_mut().unwrap() ^= 1;
    assert!(matches!(
        reader.supply(&tampered),
        Err(ObjectError::Crypto(CryptoError::ObjectMismatch))
    ));
    assert_eq!(reader.position(), 1);
    assert_eq!(reader.next_object().unwrap().object_id, chunk.id());
    assert_eq!(reader.supply(chunk).unwrap().unwrap().as_bytes(), b"u");
    assert!(matches!(
        reader.supply(chunk),
        Err(ObjectError::ValidationComplete)
    ));
    reader.finish().unwrap();
    let wrong_index = DomainIndexKey::from_bytes(DOMAIN, [3; 32]);
    let mut reader =
        FileRangeReader::new(fixture.content.clone().into_root(), &wrong_index, 1..2).unwrap();
    reader.supply(root).unwrap();
    assert!(matches!(
        reader.supply(chunk),
        Err(ObjectError::FingerprintMismatch)
    ));
    assert_eq!(reader.position(), 1);
    let foreign = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([4; 32]), [2; 32]);
    assert!(matches!(
        FileRangeReader::new(fixture.content.clone().into_root(), &foreign, 1..2),
        Err(ObjectError::WrongDomain)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn repeated_subtrees_keep_logical_offsets_and_child_roles_at_the_leaf_boundary() {
    let mut fixture = fixture(&[b"x"]);
    let mut entropy = Entropy(0x30);
    let chunk = seal_chunk(&fixture.index, b"x", &mut entropy).unwrap();
    fixture.objects.insert(chunk.object.id(), chunk.object);
    let leaf = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf((0..64).map(|_| copy_chunk(&chunk.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    fixture.objects.insert(leaf.object.id(), leaf.object);
    let branch = seal_manifest(
        DOMAIN,
        &ManifestNode::Branch(vec![copy_manifest(&leaf.descriptor), leaf.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    fixture.objects.insert(branch.object.id(), branch.object);
    fixture.content = FileContentRef::new(branch.descriptor).unwrap();
    let (bytes, visited) = read(&fixture, 63..65);
    assert_eq!(bytes, b"xx");
    assert_eq!(visited.len(), 5);
    assert_eq!(visited[1], visited[3]);
    assert_eq!(visited[2], visited[4]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn one_byte_near_two_to_the_sixty_third_byte_visits_one_path_not_the_logical_file() {
    let mut fixture = fixture(&[b"z"]);
    let mut entropy = Entropy(0x30);
    let chunk = seal_chunk(&fixture.index, b"z", &mut entropy).unwrap();
    fixture.objects.insert(chunk.object.id(), chunk.object);
    let leaf = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf((0..128).map(|_| copy_chunk(&chunk.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    fixture.objects.insert(leaf.object.id(), leaf.object);
    let mut descriptor = leaf.descriptor;
    for height in 1..=8 {
        let position = if height == 8 {
            ManifestPosition::Root
        } else {
            ManifestPosition::Child
        };
        let node = ManifestNode::Branch((0..128).map(|_| copy_manifest(&descriptor)).collect());
        let sealed = seal_manifest(DOMAIN, &node, position, &mut entropy).unwrap();
        fixture.objects.insert(sealed.object.id(), sealed.object);
        descriptor = sealed.descriptor;
    }
    fixture.content = FileContentRef::new(descriptor).unwrap();
    let end = 1_u64 << 63;
    assert_eq!(fixture.content.length(), end);
    let (bytes, visited) = read(&fixture, end - 1..end);
    assert_eq!(bytes, b"z");
    assert_eq!(visited.len(), 10);
}
