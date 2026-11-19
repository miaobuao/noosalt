use std::collections::BTreeMap;

use protocol_crypto::{EntropySource, EntropyUnavailable, ObjectKey};
use protocol_types::ObjectId;
use zeroize::Zeroizing;

use super::*;
use crate::objects::{seal_chunk, seal_manifest};

struct Entropy(u8);

impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 += 1;
        Ok(())
    }
}

fn copy<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

fn fixture() -> (
    DomainIndexKey,
    Arc<ManifestDescriptor>,
    BTreeMap<ObjectId, CipherObjectV1>,
) {
    let index =
        DomainIndexKey::from_bytes(protocol_types::AccessDomainId::from_bytes([1; 32]), [2; 32]);
    let mut entropy = Entropy(10);
    let chunk = seal_chunk(&index, b"x", &mut entropy).unwrap();
    let mut objects = BTreeMap::from([(chunk.object.id(), chunk.object)]);
    let mut node = seal_manifest(
        index.domain(),
        &ManifestNode::Leaf((0..128).map(|_| copy(&chunk.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    objects.insert(node.object.id(), node.object);
    for position in [ManifestPosition::Child, ManifestPosition::Root] {
        node = seal_manifest(
            index.domain(),
            &ManifestNode::Branch((0..128).map(|_| copy(&node.descriptor)).collect()),
            position,
            &mut entropy,
        )
        .unwrap();
        objects.insert(node.object.id(), node.object);
    }
    (index, Arc::new(node.descriptor), objects)
}

fn reject_change(state: &RangeReadCheckpoint, change: impl FnOnce(&mut RangeReadCheckpoint)) {
    let mut changed = copy(state);
    change(&mut changed);
    assert!(
        RangeReadCheckpoint::from_canonical_bytes(&Zeroizing::new(changed.to_canonical_bytes()))
            .is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn range_checkpoints_reject_invalid_envelopes_ranges_roles_and_unbounded_frontiers() {
    let (index, source, _) = fixture();
    let state = FileRangeReader::new(Arc::clone(&source), &index, 0..source.content_length())
        .unwrap()
        .into_checkpoint();
    let bytes = Zeroizing::new(state.to_canonical_bytes());
    for end in 0..bytes.len() {
        assert!(RangeReadCheckpoint::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, value) in [(0, 0x86), (1, 2)] {
        let mut bad = Zeroizing::new(bytes.to_vec());
        bad[offset] = value;
        assert!(RangeReadCheckpoint::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(RangeReadCheckpoint::from_canonical_bytes(&trailing).is_err());
    let restored: RangeReadCheckpoint = copy(&state);
    let ObjectRequest::Root(root) = &restored.pending[0].request else {
        unreachable!()
    };
    assert!(Arc::ptr_eq(root, restored.source()));
    reject_change(&state, |bad| bad.range.start = bad.range.end + 1);
    reject_change(&state, |bad| bad.range.end += 1);
    reject_change(&state, |bad| bad.cursor += 1);
    reject_change(&state, |bad| bad.pending[0].offset = 1);
    reject_change(&state, |bad| bad.pending.clear());
    reject_change(&state, |bad| {
        bad.source = Arc::new(
            ManifestDescriptor::new(
                bad.source.binding(),
                ObjectKey::from_bytes(*bad.source.key().expose_secret()),
                u64::MAX,
                u64::MAX,
            )
            .unwrap(),
        );
    });
    for count in [0, u64::MAX] {
        let mut encoder = Encoder::default();
        encoder.array(7);
        SchemaVersion.encode(&mut encoder);
        state.source.encode(&mut encoder);
        state.index.encode(&mut encoder);
        encoder.unsigned(0);
        encoder.unsigned(source.content_length());
        encoder.unsigned(0);
        encoder.array(count);
        assert!(matches!(
            RangeReadCheckpoint::from_canonical_bytes(&Zeroizing::new(encoder.into_bytes())),
            Err(DecodeError::InvalidValue)
        ));
    }
    let mut encoder = Encoder::default();
    encoder.array(7);
    SchemaVersion.encode(&mut encoder);
    state.source.encode(&mut encoder);
    state.index.encode(&mut encoder);
    for _ in 0..3 {
        encoder.unsigned(0);
    }
    encoder.array(1);
    assert!(matches!(
        RangeReadCheckpoint::from_canonical_bytes(&Zeroizing::new(encoder.into_bytes())),
        Err(DecodeError::InvalidValue)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn range_checkpoints_enforce_contiguous_spans_and_the_single_depth_first_boundary_path() {
    let (index, source, objects) = fixture();
    let mut reader =
        FileRangeReader::new(Arc::clone(&source), &index, 0..source.content_length()).unwrap();
    reader
        .supply(&objects[&reader.next_object().unwrap().object_id])
        .unwrap();
    reject_change(reader.checkpoint(), |bad| {
        let ObjectRequest::Manifest(descriptor) = &bad.pending[0].request else {
            unreachable!()
        };
        bad.pending[0].request = ObjectRequest::Root(Arc::new(copy(descriptor)));
    });
    reject_change(reader.checkpoint(), |bad| {
        let ObjectRequest::Manifest(descriptor) = &bad.pending[0].request else {
            unreachable!()
        };
        let mut binding = descriptor.binding();
        binding.domain_id = protocol_types::AccessDomainId::from_bytes([99; 32]);
        bad.pending[0].request = ObjectRequest::Manifest(
            ManifestDescriptor::new(
                binding,
                ObjectKey::from_bytes(*descriptor.key().expose_secret()),
                descriptor.height(),
                descriptor.content_length(),
            )
            .unwrap(),
        );
    });
    reader
        .supply(&objects[&reader.next_object().unwrap().object_id])
        .unwrap();
    reader
        .supply(&objects[&reader.next_object().unwrap().object_id])
        .unwrap();
    assert_eq!(reader.checkpoint().pending.len(), 1 + 3 * 127);
    let _: RangeReadCheckpoint = copy(reader.checkpoint());
    reject_change(reader.checkpoint(), |bad| bad.cursor = 1);
    reject_change(reader.checkpoint(), |bad| {
        bad.pending.last_mut().unwrap().offset = 1
    });
    reject_change(reader.checkpoint(), |bad| {
        bad.pending.remove(0);
    });
    reject_change(reader.checkpoint(), |bad| {
        bad.pending.pop();
    });
    reject_change(reader.checkpoint(), |bad| {
        let end = bad.pending.len() - 1;
        bad.pending.swap(0, end);
    });
    reject_change(reader.checkpoint(), |bad| {
        // Keep all spans and the total frontier size unchanged, but create
        // 128 unvisited higher-rank siblings after the descended child.
        let ObjectRequest::Manifest(descriptor) = &bad.pending[126].request else {
            unreachable!()
        };
        assert_eq!(descriptor.height(), 1);
        bad.pending[126].request = ObjectRequest::Manifest(
            ManifestDescriptor::new(
                descriptor.binding(),
                ObjectKey::from_bytes(*descriptor.key().expose_secret()),
                0,
                descriptor.content_length(),
            )
            .unwrap(),
        );
    });
    reader
        .supply(&objects[&reader.next_object().unwrap().object_id])
        .unwrap();
    assert_eq!(reader.position(), 1);
    let _: RangeReadCheckpoint = copy(reader.checkpoint());
    reject_change(reader.checkpoint(), |bad| {
        bad.pending.last_mut().unwrap().offset = 0
    });
    reject_change(reader.checkpoint(), |bad| bad.cursor = bad.range.end);
}
