use std::collections::BTreeMap;

use protocol_crypto::{EntropySource, EntropyUnavailable, ObjectKey};
use protocol_types::AccessDomainId;
use zeroize::Zeroizing;

use super::*;
use crate::objects::{ManifestNode, seal_chunk, seal_manifest};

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

fn reject(state: &BodyValidationCheckpoint, change: impl FnOnce(&mut BodyValidationCheckpoint)) {
    let mut bad = copy(state);
    change(&mut bad);
    assert!(
        BodyValidationCheckpoint::from_canonical_bytes(&Zeroizing::new(bad.to_canonical_bytes()))
            .is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_checkpoints_bind_root_roles_depth_first_shape_exact_index_and_ordered_context_claims() {
    let index = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([1; 32]), [2; 32]);
    let mut entropy = Entropy(10);
    let chunk = seal_chunk(&index, b"x", &mut entropy).unwrap();
    let leaf = seal_manifest(
        index.domain(),
        &ManifestNode::Leaf((0..128).map(|_| copy(&chunk.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    let branch = seal_manifest(
        index.domain(),
        &ManifestNode::Branch((0..128).map(|_| copy(&leaf.descriptor)).collect()),
        ManifestPosition::Child,
        &mut entropy,
    )
    .unwrap();
    let root = seal_manifest(
        index.domain(),
        &ManifestNode::Branch(vec![copy(&branch.descriptor), copy(&branch.descriptor)]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    let objects = BTreeMap::from([
        (chunk.object.id(), chunk.object),
        (leaf.object.id(), leaf.object),
        (branch.object.id(), branch.object),
        (root.object.id(), root.object),
    ]);
    let mut traversal = FileBodyTraversal::new(root.descriptor, &index).unwrap();
    let state = traversal.checkpoint();
    let encoded = Zeroizing::new(state.to_canonical_bytes());
    for end in 0..encoded.len() {
        assert!(BodyValidationCheckpoint::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x85), (1, 2)] {
        let mut bad = Zeroizing::new(encoded.to_vec());
        bad[offset] = byte;
        assert!(BodyValidationCheckpoint::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(encoded.to_vec());
    trailing.push(0);
    assert!(BodyValidationCheckpoint::from_canonical_bytes(&trailing).is_err());
    reject(state, |bad| bad.pending.clear());
    reject(state, |bad| bad.opened = true);
    reject(state, |bad| {
        bad.verified.insert([0; 32]);
    });
    let restored: BodyValidationCheckpoint = copy(state);
    let ObjectRequest::Root(source) = &restored.pending[0] else {
        unreachable!()
    };
    assert!(Arc::ptr_eq(source, &restored.source));
    let root = Arc::clone(&state.source);
    let mut count = 0;
    while let Some(request) = traversal.next_object() {
        traversal.supply(&objects[&request.object_id]).unwrap();
        count += 1;
        let state = traversal.checkpoint();
        reject(state, |bad| {
            bad.verified
                .remove(&ObjectRequest::Root(Arc::clone(&root)).context());
        });
        if count == 1 {
            reject(state, |bad| {
                bad.pending[0] = ObjectRequest::Root(Arc::clone(&root))
            });
            reject(state, |bad| {
                let ObjectRequest::Manifest(descriptor) = &bad.pending[0] else {
                    unreachable!()
                };
                let mut binding = descriptor.binding();
                binding.domain_id = AccessDomainId::from_bytes([99; 32]);
                bad.pending[0] = ObjectRequest::Manifest(
                    ManifestDescriptor::new(
                        binding,
                        ObjectKey::from_bytes([99; 32]),
                        descriptor.height(),
                        descriptor.content_length(),
                    )
                    .unwrap(),
                );
            });
        }
        if count == 3 {
            reject(state, |bad| {
                let last = bad.pending.len() - 1;
                bad.pending.swap(0, last);
            });
            reject(state, |bad| {
                let request = copy_request(&bad.pending[0]);
                bad.pending.push(request);
            });
        }
        let restored: BodyValidationCheckpoint = copy(state);
        assert_eq!(restored.validated_contexts(), count);
        traversal = FileBodyTraversal::resume(restored, &index).unwrap();
    }
    assert_eq!(count, 4);
    let state = traversal.finish().unwrap();
    for foreign in [false, true] {
        let wrong = DomainIndexKey::from_bytes(
            if foreign {
                AccessDomainId::from_bytes([99; 32])
            } else {
                index.domain()
            },
            [99; 32],
        );
        assert!(
            matches!(FileBodyTraversal::resume(copy(&state), &wrong), Err(error) if error == if foreign { ObjectError::WrongDomain } else { ObjectError::FingerprintMismatch })
        );
    }
    let mut encoded = Encoder::default();
    encoded.array(6);
    SchemaVersion.encode(&mut encoded);
    root.encode(&mut encoded);
    index.fingerprint(&[]).encode(&mut encoded);
    encoded.boolean(true);
    encoded.array(0);
    encoded.array(2);
    encoded.bytes(&[0; 32]);
    encoded.bytes(&[0; 32]);
    assert_eq!(
        BodyValidationCheckpoint::from_canonical_bytes(&Zeroizing::new(encoded.into_bytes())).err(),
        Some(DecodeError::NonCanonical)
    );
    let mut encoded = Encoder::default();
    encoded.array(6);
    SchemaVersion.encode(&mut encoded);
    root.encode(&mut encoded);
    index.fingerprint(&[]).encode(&mut encoded);
    encoded.boolean(true);
    encoded.array(u64::MAX);
    assert_eq!(
        BodyValidationCheckpoint::from_canonical_bytes(&Zeroizing::new(encoded.into_bytes())).err(),
        Some(DecodeError::InvalidValue)
    );
}

fn copy_request(request: &ObjectRequest) -> ObjectRequest {
    match request {
        ObjectRequest::Root(root) => ObjectRequest::Root(Arc::clone(root)),
        ObjectRequest::Manifest(descriptor) => ObjectRequest::Manifest(copy(descriptor)),
        ObjectRequest::Chunk(descriptor) => ObjectRequest::Chunk(copy(descriptor)),
    }
}
