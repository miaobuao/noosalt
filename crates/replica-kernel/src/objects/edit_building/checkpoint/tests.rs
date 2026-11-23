use std::collections::BTreeMap;

use protocol_crypto::{EntropySource, EntropyUnavailable, ObjectKey};
use protocol_types::AccessDomainId;

use super::*;
use crate::objects::{ManifestNode, seal_chunk, seal_manifest};

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, out: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        out.fill(self.0);
        self.0 += 1;
        Ok(())
    }
}

fn copy<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

fn reject(state: &EditBuildCheckpoint, change: impl FnOnce(&mut EditBuildCheckpoint)) {
    let mut changed = copy(state);
    change(&mut changed);
    assert!(
        EditBuildCheckpoint::from_canonical_bytes(&Zeroizing::new(changed.to_canonical_bytes()))
            .is_err()
    );
}

fn other_key(root: &ManifestDescriptor) -> Arc<ManifestDescriptor> {
    Arc::new(
        ManifestDescriptor::new(
            root.binding(),
            ObjectKey::from_bytes([99; 32]),
            root.height(),
            root.content_length(),
        )
        .unwrap(),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn edit_build_checkpoints_bind_each_nested_request_and_rewritten_span_without_reviving_proofs() {
    let index = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([1; 32]), [2; 32]);
    let mut entropy = Entropy(10);
    let chunk = seal_chunk(&index, b"abcdef", &mut entropy).unwrap();
    let root = seal_manifest(
        index.domain(),
        &ManifestNode::Leaf(vec![chunk.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    let source = Arc::new(root.descriptor);
    let mut objects = BTreeMap::from([
        (chunk.object.id(), chunk.object),
        (root.object.id(), root.object),
    ]);
    let state = FileEditBuilder::new(Arc::clone(&source), &index, 2..4)
        .unwrap()
        .into_checkpoint();
    let bytes = Zeroizing::new(state.to_canonical_bytes());
    for end in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(EditBuildCheckpoint::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, value) in [(0, 0x87), (1, 2)] {
        let mut bad = Zeroizing::new(bytes.to_vec());
        bad[offset] = value;
        assert!(EditBuildCheckpoint::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(EditBuildCheckpoint::from_canonical_bytes(&trailing).is_err());
    reject(&state, |s| s.data.source = other_key(&s.data.source));
    reject(&state, |s| s.data.range = 2..7);
    reject(&state, |s| s.data.range = 1..4);
    reject(&state, |s| s.data.replacement_length = u64::MAX);
    reject(&state, |s| s.data.input_eof = true);
    reject(&state, |s| {
        let EditBuildStep::Rechunk(r) = &mut s.step else {
            unreachable!()
        };
        r.builder.finish_input();
    });
    reject(&state, |s| {
        let EditBuildStep::Rechunk(r) = &mut s.step else {
            unreachable!()
        };
        r.builder = ManifestBuilder::new(AccessDomainId::from_bytes([99; 32]));
    });
    let wrong = DomainIndexKey::from_bytes(index.domain(), [99; 32]);
    reject(&state, |s| {
        let EditBuildStep::Rechunk(r) = &mut s.step else {
            unreachable!()
        };
        r.editor = FileEditChunker::new(Arc::clone(&source), &wrong, 2..4)
            .unwrap()
            .into_checkpoint();
    });
    let mut builder = FileEditBuilder::resume(state, &index).unwrap();
    let mut submitted = false;
    let mut checked_replace = false;
    let mut checked_chunk = false;
    while builder.root().is_none() {
        let state = builder.into_checkpoint();
        if matches!(state.step, EditBuildStep::Replace { .. }) && !checked_replace {
            reject(&state, |s| s.data.input_eof = false);
            reject(&state, |s| {
                let EditBuildStep::Replace { rewritten, .. } = &mut s.step else {
                    unreachable!()
                };
                rewritten.length += 1;
            });
            reject(&state, |s| {
                let EditBuildStep::Replace { replace, .. } = &mut s.step else {
                    unreachable!()
                };
                **replace = ManifestReplace::new(
                    other_key(&source),
                    replace.range(),
                    Arc::clone(replace.replacement()),
                )
                .unwrap();
            });
            checked_replace = true;
        }
        builder = FileEditBuilder::resume(copy(&state), &index).unwrap();
        if let Some(pending) = builder.pending_manifest() {
            let node = seal_manifest(
                index.domain(),
                pending.node(),
                pending.position(),
                &mut entropy,
            )
            .unwrap();
            objects.insert(node.object.id(), node.object.clone());
            builder.accept_manifest(node).unwrap();
        } else if let Some(boundary) = builder.boundary() {
            if !checked_chunk {
                let wrong = seal_chunk(&index, b"xxxxx", &mut entropy).unwrap();
                assert_eq!(
                    builder.accept_chunk_reference(wrong.descriptor),
                    Err(ObjectError::FingerprintMismatch)
                );
                assert_eq!(
                    *Zeroizing::new(builder.into_checkpoint().to_canonical_bytes()),
                    *Zeroizing::new(state.to_canonical_bytes())
                );
                builder = FileEditBuilder::resume(copy(&state), &index).unwrap();
                checked_chunk = true;
            }
            let chunk = seal_chunk(&index, builder.pending_bytes().unwrap(), &mut entropy).unwrap();
            objects.insert(chunk.object.id(), chunk.object);
            assert_eq!(
                builder.accept_chunk_reference(chunk.descriptor),
                Ok(boundary)
            );
        } else if let Some(binding) = builder.next_object() {
            builder.supply(&objects[&binding.object_id]).unwrap();
        } else {
            assert!(builder.needs_input());
            assert!(!submitted);
            assert_eq!(builder.push(b"X"), Ok(1));
            submitted = true;
            builder.finish_input();
        }
    }
    assert!(checked_chunk && checked_replace && submitted);
    let state = builder.into_checkpoint();
    assert_eq!(state.processed_length(), 5);
    reject(&state, |s| s.data.input_eof = false);
    for range in [2..6, 0..3, 0..7] {
        reject(&state, |s| {
            let EditBuildStep::Complete { rewritten, .. } = &mut s.step else {
                unreachable!()
            };
            rewritten.source = range;
        });
    }
    reject(&state, |s| {
        let EditBuildStep::Complete { rewritten, .. } = &mut s.step else {
            unreachable!()
        };
        rewritten.length += 1;
    });
    reject(&state, |s| {
        let EditBuildStep::Complete { root, .. } = &mut s.step else {
            unreachable!()
        };
        *root = Arc::clone(&source);
    });
    assert!(matches!(
        FileEditBuilder::resume(copy(&state), &wrong),
        Err(ObjectError::FingerprintMismatch)
    ));
    let foreign = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([99; 32]), [2; 32]);
    assert!(matches!(
        FileEditBuilder::resume(copy(&state), &foreign),
        Err(ObjectError::WrongDomain)
    ));
    let builder = FileEditBuilder::resume(copy(&state), &index).unwrap();
    assert_eq!(builder.root().unwrap().content_length(), 5);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_full_manifest_frontier_blocks_input_and_reads_until_its_original_proposal_is_accepted() {
    use crate::objects::{MAX_MANIFEST_ENTRIES, MIN_CHUNK_BYTES, MIN_MANIFEST_ENTRIES};
    use protocol_types::{ObjectId, cipher::CipherKind};

    let index = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([1; 32]), [2; 32]);
    let mut entropy = Entropy(10);
    let source = seal_manifest(
        index.domain(),
        &ManifestNode::EmptyRoot,
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    let reference = |length, fingerprint| {
        ChunkDescriptor::new(
            ObjectBinding {
                object_id: ObjectId::from_bytes([3; 32]),
                domain_id: index.domain(),
                kind: CipherKind::DataChunk,
                plaintext_length: length,
            },
            ObjectKey::from_bytes([4; 32]),
            fingerprint,
        )
        .unwrap()
    };
    let count = MAX_MANIFEST_ENTRIES + MIN_MANIFEST_ENTRIES - 1;
    let processed = count as u64 * MIN_CHUNK_BYTES;
    let replacement_length = processed + MAX_CHUNK_BYTES;
    let mut manifest = ManifestBuilder::new(index.domain());
    for _ in 0..count {
        manifest
            .push_chunk(reference(MIN_CHUNK_BYTES, index.fingerprint(b"past")))
            .unwrap();
    }
    // Virtual acknowledged construction history avoids processing 191 large
    // chunks. These private references are not proof of past bodies or cuts.
    let mut encoded = Encoder::default();
    encoded.array(8);
    SchemaVersion.encode(&mut encoded);
    source.descriptor.encode(&mut encoded);
    index.fingerprint(&[]).encode(&mut encoded);
    encoded.unsigned(0);
    encoded.unsigned(0);
    encoded.unsigned(replacement_length);
    encoded.boolean(false);
    encoded.array(7);
    encoded.unsigned(0);
    encoded.array(6);
    SchemaVersion.encode(&mut encoded);
    index.domain().encode(&mut encoded);
    index.fingerprint(&[]).encode(&mut encoded);
    encoded.unsigned(processed);
    encoded.unsigned(0);
    encoded.bytes(&Zeroizing::new(vec![
        0;
        usize::try_from(MAX_CHUNK_BYTES)
            .unwrap()
    ]));
    encoded.array(1);
    encoded.unsigned(1);
    encoded.array(1);
    encoded.unsigned(0);
    encoded.null();
    encoded.unsigned(0);
    encoded.array(1);
    encoded.unsigned(0);
    let editor =
        EditChunkingCheckpoint::from_canonical_bytes(&Zeroizing::new(encoded.into_bytes()))
            .unwrap();
    let checkpoint = EditBuildCheckpoint {
        data: EditBuildData {
            source: Arc::new(source.descriptor),
            range: 0..0,
            index: index.fingerprint(&[]),
            replacement_length,
            input_eof: false,
        },
        step: EditBuildStep::Rechunk(Box::new(RewriteStep {
            editor,
            builder: manifest,
        })),
    };
    let mut builder = FileEditBuilder::resume(copy(&checkpoint), &index).unwrap();
    let boundary = builder.boundary().unwrap();
    let descriptor = reference(
        boundary.length,
        index.fingerprint(builder.pending_bytes().unwrap()),
    );
    builder.accept_chunk_reference(descriptor).unwrap();
    let pending = builder.pending_manifest().unwrap();
    assert_eq!(pending.position(), ManifestPosition::Child);
    let sealed = seal_manifest(
        index.domain(),
        pending.node(),
        pending.position(),
        &mut entropy,
    )
    .unwrap();
    let checkpoint = builder.into_checkpoint();
    let mut builder = FileEditBuilder::resume(copy(&checkpoint), &index).unwrap();
    assert!(!builder.needs_input());
    assert!(builder.next_object().is_none());
    assert!(builder.boundary().is_none());
    assert!(builder.pending_bytes().is_none());
    assert_eq!(builder.push(b"later"), Err(ObjectError::PendingOutput));
    assert_eq!(
        builder.supply(&source.object),
        Err(ObjectError::PendingOutput)
    );
    assert_eq!(
        *Zeroizing::new(builder.into_checkpoint().to_canonical_bytes()),
        *Zeroizing::new(checkpoint.to_canonical_bytes())
    );
    let mut builder = FileEditBuilder::resume(copy(&checkpoint), &index).unwrap();
    builder.accept_manifest(sealed).unwrap();
    assert!(builder.pending_manifest().is_none());
    assert!(builder.needs_input());
    assert_eq!(builder.push(b"later"), Ok(5));
}
