use std::collections::BTreeMap;

use protocol_crypto::{EntropySource, EntropyUnavailable, ObjectKey};
use protocol_types::{AccessDomainId, ObjectId};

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

struct Fixture {
    index: DomainIndexKey,
    source: Arc<ManifestDescriptor>,
    objects: BTreeMap<ObjectId, CipherObjectV1>,
}

impl Fixture {
    fn new(bytes: &[u8]) -> Self {
        let index = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([1; 32]), [2; 32]);
        let mut entropy = Entropy(10);
        let chunk = seal_chunk(&index, bytes, &mut entropy).unwrap();
        let root = seal_manifest(
            index.domain(),
            &ManifestNode::Leaf(vec![chunk.descriptor]),
            ManifestPosition::Root,
            &mut entropy,
        )
        .unwrap();
        Self {
            index,
            source: Arc::new(root.descriptor),
            objects: BTreeMap::from([
                (root.object.id(), root.object),
                (chunk.object.id(), chunk.object),
            ]),
        }
    }

    fn edit(&self, range: Range<u64>) -> FileEditChunker<'_> {
        FileEditChunker::new(Arc::clone(&self.source), &self.index, range).unwrap()
    }

    fn supply(&self, edit: &mut FileEditChunker<'_>) {
        edit.supply(&self.objects[&edit.next_object().unwrap().object_id])
            .unwrap();
    }
}

fn copy<T: WireValue>(value: &T) -> T {
    T::from_canonical_bytes(&Zeroizing::new(value.to_canonical_bytes())).unwrap()
}

fn reject_change(state: &EditChunkingCheckpoint, change: impl FnOnce(&mut EditChunkingCheckpoint)) {
    let mut changed = copy(state);
    change(&mut changed);
    assert!(
        EditChunkingCheckpoint::from_canonical_bytes(&Zeroizing::new(changed.to_canonical_bytes()))
            .is_err()
    );
}

fn active(state: &mut EditChunkingCheckpoint) -> &mut EditFrontier<ChunkingCheckpoint> {
    let EditState::Active(active) = &mut state.state else {
        unreachable!()
    };
    active
}

fn other_key(source: &ManifestDescriptor) -> Arc<ManifestDescriptor> {
    Arc::new(
        ManifestDescriptor::new(
            source.binding(),
            ObjectKey::from_bytes([99; 32]),
            source.height(),
            source.content_length(),
        )
        .unwrap(),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn edit_checkpoints_reject_changed_contexts_phase_drift_and_inconsistent_lengths() {
    let fixture = Fixture::new(b"abcdef");
    let state = fixture.edit(2..4).into_checkpoint();
    let bytes = Zeroizing::new(state.to_canonical_bytes());
    for end in 0..bytes.len() {
        assert!(EditChunkingCheckpoint::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x87), (1, 2)] {
        let mut bad = Zeroizing::new(bytes.to_vec());
        bad[offset] = byte;
        assert!(EditChunkingCheckpoint::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(EditChunkingCheckpoint::from_canonical_bytes(&trailing).is_err());
    reject_change(&state, |s| s.data.range.start = 5);
    reject_change(&state, |s| s.data.range.end = 7);
    reject_change(&state, |s| s.data.replacement_length = u64::MAX);
    reject_change(&state, |s| s.data.replacement_length = 1);
    reject_change(&state, |s| s.data.source = other_key(&s.data.source));
    reject_change(&state, |s| active(s).anchor = Some(0));
    reject_change(&state, |s| active(s).tail_position += 1);
    reject_change(&state, |s| active(s).boundaries.push_back(6));
    reject_change(&state, |s| active(s).phase = EditSource::Replacement);
    reject_change(&state, |s| {
        active(s).chunker = {
            let mut chunker = FileChunker::new(&fixture.index);
            chunker.push(b"x").unwrap();
            chunker.into_checkpoint()
        }
    });
    reject_change(&state, |s| {
        active(s).phase = EditSource::Prefix(
            RangeReadCheckpoint::new(Arc::clone(&fixture.source), &fixture.index, 1..3).unwrap(),
        )
    });
    for index in [
        DomainIndexKey::from_bytes(fixture.index.domain(), [99; 32]),
        DomainIndexKey::from_bytes(AccessDomainId::from_bytes([99; 32]), [2; 32]),
    ] {
        reject_change(&state, |s| {
            active(s).chunker = FileChunker::new(&index).into_checkpoint()
        });
        reject_change(&state, |s| s.data.index = index.fingerprint(&[]));
    }
    let mut edit = FileEditChunker::resume(state, &fixture.index).unwrap();
    fixture.supply(&mut edit);
    fixture.supply(&mut edit);
    let state = edit.into_checkpoint();
    reject_change(&state, |s| active(s).anchor = None);
    reject_change(&state, |s| active(s).anchor = Some(2));
    reject_change(&state, |s| active(s).anchor = Some(u64::MAX));
    reject_change(&state, |s| s.data.replacement_length = 1);
    reject_change(&state, |s| s.data.input_eof = true);
    reject_change(&state, |s| active(s).tail_position += 1);
    reject_change(&state, |s| active(s).boundaries[0] = 7);
    reject_change(&state, |s| active(s).boundaries.extend([5, 6]));
    reject_change(&state, |s| active(s).boundaries.resize(4, 6));
    reject_change(&state, |s| {
        active(s).pending = Some(SourceFragment {
            bytes: Zeroizing::new(vec![0]),
            consumed: 0,
        })
    });
    let mut edit = FileEditChunker::resume(state, &fixture.index).unwrap();
    edit.finish_input();
    let state = edit.into_checkpoint();
    reject_change(&state, |s| s.data.input_eof = false);
    reject_change(&state, |s| active(s).phase = EditSource::Replacement);
    reject_change(&state, |s| {
        active(s).phase = EditSource::Suffix(
            RangeReadCheckpoint::new(Arc::clone(&fixture.source), &fixture.index, 3..6).unwrap(),
        )
    });
    reject_change(&state, |s| {
        active(s).phase = EditSource::Suffix(
            RangeReadCheckpoint::new(other_key(&fixture.source), &fixture.index, 4..6).unwrap(),
        )
    });
    let wrong_index = DomainIndexKey::from_bytes(fixture.index.domain(), [99; 32]);
    reject_change(&state, |s| {
        active(s).phase = EditSource::Suffix(
            RangeReadCheckpoint::new(Arc::clone(&fixture.source), &wrong_index, 4..6).unwrap(),
        )
    });
    let mut edit = FileEditChunker::resume(state, &fixture.index).unwrap();
    fixture.supply(&mut edit);
    fixture.supply(&mut edit);
    let state = edit.into_checkpoint();
    reject_change(&state, |s| active(s).boundaries.clear());
    reject_change(&state, |s| active(s).boundaries.push_front(3));
    reject_change(&state, |s| active(s).tail_position -= 1);
    reject_change(&state, |s| {
        active(s).chunker = {
            let mut chunker = FileChunker::new(&fixture.index);
            chunker.push(b"abef").unwrap();
            chunker.into_checkpoint()
        }
    });
    let mut edit = FileEditChunker::resume(state, &fixture.index).unwrap();
    assert_eq!(edit.pending_bytes(), Some(&b"abef"[..]));
    edit.consume_chunk().unwrap();
    let state = edit.into_checkpoint();
    reject_change(&state, |s| s.data.input_eof = false);
    for range in [1..6, 0..3, 0..7] {
        reject_change(&state, |s| {
            let EditState::Complete(result) = &mut s.state else {
                unreachable!()
            };
            result.source = range;
        });
    }
    reject_change(&state, |s| {
        let EditState::Complete(result) = &mut s.state else {
            unreachable!()
        };
        result.length += 1;
    });
    let edit = FileEditChunker::resume(copy(&state), &fixture.index).unwrap();
    assert_eq!(edit.result().unwrap().content_length(), 4);
    for completed in [false, true] {
        let checkpoint = if completed {
            copy(&state)
        } else {
            fixture.edit(2..4).into_checkpoint()
        };
        assert!(matches!(
            FileEditChunker::resume(checkpoint, &wrong_index),
            Err(ObjectError::FingerprintMismatch)
        ));
        let foreign = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([99; 32]), [2; 32]);
        let checkpoint = if completed {
            copy(&state)
        } else {
            fixture.edit(2..4).into_checkpoint()
        };
        assert!(matches!(
            FileEditChunker::resume(checkpoint, &foreign),
            Err(ObjectError::WrongDomain)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn edit_recovery_keeps_only_unconsumed_source_bytes_and_rederives_pending_cuts() {
    let fixture = Fixture::new(&vec![0x5a; usize::try_from(MAX_CHUNK_BYTES).unwrap()]);
    let mut edit = fixture.edit(0..0);
    edit.push(b"x").unwrap();
    edit.finish_input();
    fixture.supply(&mut edit);
    fixture.supply(&mut edit);
    let boundary = edit.boundary().unwrap();
    let hash = blake3::hash(edit.pending_bytes().unwrap());
    let state = edit.into_checkpoint();
    let EditState::Active(frontier) = &state.state else {
        unreachable!()
    };
    let pending = frontier.pending.as_ref().unwrap();
    assert_eq!(pending.remaining(), &[0x5a]);
    assert!(pending.bytes[..pending.consumed].iter().all(|b| *b == 0));
    let mut malformed: EditChunkingCheckpoint = copy(&state);
    active(&mut malformed)
        .pending
        .as_mut()
        .unwrap()
        .bytes
        .clear();
    active(&mut malformed).pending.as_mut().unwrap().consumed = 0;
    assert!(
        EditChunkingCheckpoint::from_canonical_bytes(&Zeroizing::new(
            malformed.to_canonical_bytes()
        ))
        .is_err()
    );
    let mut restored: EditChunkingCheckpoint = copy(&state);
    let frontier = active(&mut restored);
    let pending = frontier.pending.as_ref().unwrap();
    assert_eq!(pending.consumed, 0);
    assert_eq!(&*pending.bytes, &[0x5a]);
    assert_eq!(frontier.tail_position, MAX_CHUNK_BYTES - 1);
    let mut edit = FileEditChunker::resume(restored, &fixture.index).unwrap();
    assert_eq!(edit.boundary(), Some(boundary));
    assert_eq!(blake3::hash(edit.pending_bytes().unwrap()), hash);
    let mut length = 0;
    while edit.result().is_none() {
        assert!(edit.next_object().is_none());
        let boundary = edit.consume_chunk().unwrap();
        length += boundary.length;
        edit = FileEditChunker::resume(copy(&edit.into_checkpoint()), &fixture.index).unwrap();
    }
    assert_eq!(length, MAX_CHUNK_BYTES + 1);
    assert_eq!(edit.result().unwrap().source_range(), 0..MAX_CHUNK_BYTES);
}
