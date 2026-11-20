use protocol_crypto::{DomainIndexKey, ObjectBinding, ObjectKey};
use protocol_types::cipher::CipherKind;
use protocol_types::{AccessDomainId, DeviceId, FactId, FileVersionId, ResourceId, UserId};
use replica_kernel::objects::{FileEditBuilder, FileRangeReader};

use super::*;
use crate::editing::EditIndex;

fn root(domain: AccessDomainId, id: u8, length: u64) -> ManifestDescriptor {
    ManifestDescriptor::new(
        ObjectBinding {
            object_id: ObjectId::from_bytes([id; 32]),
            domain_id: domain,
            kind: CipherKind::ManifestBranch,
            plaintext_length: 16,
        },
        ObjectKey::from_bytes([id + 1; 32]),
        0,
        length,
    )
    .unwrap()
}

fn fixture() -> FileEdit {
    let domain = AccessDomainId::from_bytes([1; 32]);
    let key = DomainIndexKey::from_bytes(domain, [2; 32]);
    let source = root(domain, 10, 6);
    let input = root(domain, 20, 2);
    FileEdit {
        binding: EditBinding {
            subject: Subject {
                user: UserId::from_bytes([3; 32]),
                device: DeviceId::from_bytes([4; 32]),
            },
            status: FileEditStatus {
                id: FileImportId::from_bytes([5; 32]),
                target: ResourceRef {
                    domain,
                    resource: ResourceId::from_bytes([6; 32]),
                },
                origin: FileImportOrigin::ByteRange {
                    base: FileVersionId::from_fact_id(FactId::from_object_id(
                        ObjectId::from_bytes([7; 32]),
                    )),
                    start: 2,
                    end: 4,
                },
                input_length: 2,
                consumed_input: 0,
                incorporated: 0,
                pieces: 0,
                root: None,
                revision: RecordRevision::FIRST,
            },
            source: source.binding().object_id,
            input: input.binding().object_id,
        },
        editor: FileEditBuilder::new(source, &key, 2..4)
            .unwrap()
            .into_checkpoint(),
        input: FileRangeReader::new(input, &key, 0..2)
            .unwrap()
            .into_checkpoint(),
        pending: None,
    }
}

fn copy(edit: &FileEdit) -> FileEdit {
    FileEdit::from_canonical_bytes(&Zeroizing::new(edit.to_canonical_bytes())).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_edit_records_bind_both_frontiers_and_never_encode_runtime_qualification() {
    let edit = fixture();
    let encoded = Zeroizing::new(edit.to_canonical_bytes());
    assert_eq!(&encoded[..2], &[0x85, 1]);
    assert_eq!(*Zeroizing::new(copy(&edit).to_canonical_bytes()), *encoded);
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(FileEdit::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x84), (1, 2)] {
        let mut bad = Zeroizing::new(encoded.to_vec());
        bad[offset] = byte;
        assert!(FileEdit::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(encoded.to_vec());
    trailing.push(0);
    assert!(FileEdit::from_canonical_bytes(&trailing).is_err());
    for corruption in 0..9 {
        let mut changed = copy(&edit);
        match corruption {
            0 => changed.binding.status.origin = FileImportOrigin::Whole { base: None },
            1 => {
                let FileImportOrigin::ByteRange { start, .. } = &mut changed.binding.status.origin
                else {
                    unreachable!()
                };
                *start = 1;
            }
            2 => changed.binding.status.input_length += 1,
            3 => changed.binding.status.consumed_input += 1,
            4 => changed.binding.status.incorporated += 1,
            5 => changed.binding.status.root = Some(changed.binding.source),
            6 => changed.binding.source = ObjectId::from_bytes([99; 32]),
            7 => changed.binding.input = ObjectId::from_bytes([99; 32]),
            _ => changed.pending = Some(PendingInput::new(Zeroizing::new(vec![0]))),
        }
        assert!(
            FileEdit::from_canonical_bytes(&Zeroizing::new(changed.to_canonical_bytes())).is_err()
        );
    }
    let mut pending = PendingInput::new(Zeroizing::new(vec![1, 2, 3]));
    pending.consume(2);
    assert_eq!(&pending.bytes[..2], &[0, 0]);
    assert_eq!(pending.to_canonical_bytes(), [0x41, 3]);
    let restored = PendingInput::from_canonical_bytes(&pending.to_canonical_bytes()).unwrap();
    assert_eq!(restored.remaining(), [3]);
    assert!(PendingInput::from_canonical_bytes(&[0x40]).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn edit_index_only_accepts_fixed_inputs_monotonic_progress_and_one_output_ordinal() {
    let edit = fixture();
    let mut index = EditIndex::default();
    index.validate(&edit.binding).unwrap();
    index.record(edit.binding.clone());
    let mut next = edit.binding.clone();
    next.status.revision = RecordRevision::FIRST.next().unwrap();
    index.validate(&next).unwrap();
    for corruption in 0..8 {
        let mut changed = next.clone();
        match corruption {
            0 => changed.status.revision = RecordRevision::FIRST,
            1 => changed.status.input_length += 1,
            2 => changed.status.target.resource = ResourceId::from_bytes([99; 32]),
            3 => changed.source = ObjectId::from_bytes([99; 32]),
            4 => changed.input = ObjectId::from_bytes([99; 32]),
            5 => changed.status.incorporated = 1,
            6 => changed.status.pieces = 2,
            _ => {
                changed.status.pieces = 1;
                changed.status.consumed_input = 1;
            }
        }
        assert_eq!(index.validate(&changed), Err(IntentError::InvalidFileEdit));
    }
    next.status.consumed_input = 2;
    next.status.root = Some(edit.binding.source);
    index.validate(&next).unwrap();
    index.record(next.clone());
    next.status.revision = next.status.revision.next().unwrap();
    assert_eq!(index.validate(&next), Err(IntentError::InvalidFileEdit));
}
