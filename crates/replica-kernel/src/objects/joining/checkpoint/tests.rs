use std::collections::BTreeMap;

use protocol_crypto::{DomainIndexKey, EntropySource, EntropyUnavailable};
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

fn fixture() -> (ManifestConcat, BTreeMap<ObjectId, CipherObjectV1>, Entropy) {
    let domain = AccessDomainId::from_bytes([1; 32]);
    let mut entropy = Entropy(10);
    let mut objects = BTreeMap::new();
    let chunk = seal_chunk(
        &DomainIndexKey::from_bytes(domain, [2; 32]),
        b"x",
        &mut entropy,
    )
    .unwrap();
    objects.insert(chunk.object.id(), chunk.object);
    let leaf = seal_manifest(
        domain,
        &ManifestNode::Leaf((0..128).map(|_| copy(&chunk.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    objects.insert(leaf.object.id(), leaf.object);
    let branch = seal_manifest(
        domain,
        &ManifestNode::Branch((0..128).map(|_| copy(&leaf.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    objects.insert(branch.object.id(), branch.object);
    let tall = seal_manifest(
        domain,
        &ManifestNode::Branch(vec![copy(&branch.descriptor), branch.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    objects.insert(tall.object.id(), tall.object);
    let short = seal_manifest(
        domain,
        &ManifestNode::Leaf(vec![chunk.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    objects.insert(short.object.id(), short.object);
    (
        ManifestConcat::new(tall.descriptor, short.descriptor).unwrap(),
        objects,
        entropy,
    )
}

fn rejected(concat: &ManifestConcat) {
    assert!(
        ManifestConcat::from_canonical_bytes(&Zeroizing::new(concat.to_canonical_bytes())).is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn concat_checkpoints_reject_malformed_modes_roles_spans_and_unbounded_frontiers() {
    let (mut concat, objects, mut entropy) = fixture();
    let original = Zeroizing::new(concat.to_canonical_bytes());
    let (original_root, _) = concat.reading.as_ref().unwrap().expected();
    let original_root = Arc::new(copy::<ManifestDescriptor>(original_root));
    for end in 0..original.len() {
        assert!(ManifestConcat::from_canonical_bytes(&original[..end]).is_err());
    }
    for (offset, value) in [(0, 0x86), (1, 2)] {
        let mut bytes = Zeroizing::new(original.to_vec());
        bytes[offset] = value;
        assert!(ManifestConcat::from_canonical_bytes(&bytes).is_err());
    }
    let mut trailing = Zeroizing::new(original.to_vec());
    trailing.push(0);
    assert!(ManifestConcat::from_canonical_bytes(&trailing).is_err());

    let mut bad: ManifestConcat = copy(&concat);
    bad.length += 1;
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    bad.domain = AccessDomainId::from_bytes([3; 32]);
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    bad.reading = None;
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    let Reading::Left { left, right } = bad.reading.take().unwrap() else {
        unreachable!()
    };
    bad.reading = Some(Reading::Right { left, right });
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    let (descriptor, _) = bad.reading.as_ref().unwrap().expected();
    bad.root = Some(Arc::new(copy(descriptor)));
    rejected(&bad);

    concat
        .supply(&objects[&concat.next_object().unwrap().object_id])
        .unwrap();
    let mut bad: ManifestConcat = copy(&concat);
    bad.frames[0].prefix = false;
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    bad.frames[0].siblings.clear();
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    let Reading::Left { left, right } = bad.reading.take().unwrap() else {
        unreachable!()
    };
    let Input::Child(left) = left else {
        unreachable!()
    };
    bad.reading = Some(Reading::Left {
        left: Input::Root(Arc::new(left)),
        right,
    });
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    let Reading::Left { left, .. } = bad.reading.take().unwrap() else {
        unreachable!()
    };
    bad.length = left.expected().0.content_length()
        + original_root.content_length()
        + bad.frames[0].siblings[0].content_length();
    bad.reading = Some(Reading::Right {
        left,
        right: Input::Root(original_root),
    });
    rejected(&bad);

    concat
        .supply(&objects[&concat.next_object().unwrap().object_id])
        .unwrap();
    assert_eq!(concat.frames.len(), 2);
    let mut bad: ManifestConcat = copy(&concat);
    bad.frames[1].prefix = false;
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    bad.frames[1].siblings.truncate(MIN_MANIFEST_ENTRIES - 2);
    rejected(&bad);

    while let Some(binding) = concat.next_object() {
        concat.supply(&objects[&binding.object_id]).unwrap();
    }
    assert_eq!(concat.output.as_ref().unwrap().pending.len(), 2);
    let mut bad: ManifestConcat = copy(&concat);
    bad.output.as_mut().unwrap().pending[0].position = ManifestPosition::Root;
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    bad.output.as_mut().unwrap().pending.clear();
    rejected(&bad);
    let mut bad: ManifestConcat = copy(&concat);
    let sibling = copy(&bad.frames[0].siblings[0]);
    bad.output.as_mut().unwrap().accepted.push(sibling);
    rejected(&bad);

    let pending = concat.pending_manifest().unwrap();
    let sealed = seal_manifest(
        concat.domain(),
        pending.node(),
        pending.position(),
        &mut entropy,
    )
    .unwrap();
    concat.accept_manifest(sealed).unwrap();
    assert_eq!(concat.output.as_ref().unwrap().accepted.len(), 1);
    let mut bad: ManifestConcat = copy(&concat);
    bad.output.as_mut().unwrap().accepted[0] = copy(&bad.frames[0].siblings[0]);
    rejected(&bad);

    // The eleventh level cannot fit positive chunks at minimum occupancy in
    // u64 bytes. Reject before asking for that frame's encoded body.
    let mut encoder = Encoder::default();
    encoder.array(7);
    SchemaVersion.encode(&mut encoder);
    concat.domain.encode(&mut encoder);
    encoder.unsigned(u64::MAX);
    encoder.null();
    encoder.array(u64::MAX);
    for _ in 0..10 {
        concat.frames[0].encode(&mut encoder);
    }
    assert!(matches!(
        ManifestConcat::from_canonical_bytes(&Zeroizing::new(encoder.into_bytes())),
        Err(DecodeError::InvalidValue)
    ));

    for accepted in [false, true] {
        let mut encoder = Encoder::default();
        encoder.array(2);
        encoder.array(if accepted { 1 } else { u64::MAX });
        if accepted {
            let pending = concat.pending_manifest().unwrap();
            encoder.array(2);
            encoder.unsigned(1);
            pending.node.encode(&mut encoder);
            encoder.array(u64::MAX);
        }
        assert!(OutputBatch::from_canonical_bytes(&Zeroizing::new(encoder.into_bytes())).is_err());
    }
}
