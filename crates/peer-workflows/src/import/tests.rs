use protocol_crypto::{EntropySource, EntropyUnavailable};
use protocol_types::{
    AccessDomainId, DeviceId, FactId, FileVersionId, ObjectWorkId, ResourceId, UserId,
};
use replica_kernel::objects::{ManifestPosition, seal_chunk, seal_manifest};
use zeroize::Zeroizing;

use super::*;
use crate::work::{WorkBinding, WorkIndex};

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, bytes: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        bytes.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

fn import() -> FileImport {
    let subject = Subject {
        user: UserId::from_bytes([1; 32]),
        device: DeviceId::from_bytes([2; 32]),
    };
    let target = ResourceRef {
        domain: AccessDomainId::from_bytes([3; 32]),
        resource: ResourceId::from_bytes([4; 32]),
    };
    let index = DomainIndexKey::from_bytes(target.domain, [5; 32]);
    FileImport::new(
        subject,
        FileImportId::from_bytes([6; 32]),
        &FileImportInput {
            target,
            origin: FileImportOrigin::Whole { base: None },
            index: &index,
        },
    )
}

fn state(stage: u8) -> FileImport {
    let mut import = import();
    if stage > 0 {
        import.chunker.push(b"x").unwrap();
        import.receipt = Some(InputReceipt {
            offset: 0,
            length: 1,
            fingerprint: import.index.fingerprint(b"x"),
        });
    }
    if stage > 1 {
        import.chunker.finish_input();
    }
    if stage > 2 {
        let chunk = seal_chunk(&import.index, b"x", &mut Entropy(10)).unwrap();
        import.builder.push_chunk(chunk.descriptor).unwrap();
        import.chunker.consume_chunk().unwrap();
        import.builder.finish_input();
        import.binding.status.pieces = 1;
    }
    if stage > 3 {
        let pending = import.builder.pending_manifest().unwrap();
        let node = seal_manifest(
            import.index.domain(),
            pending.node(),
            ManifestPosition::Root,
            &mut Entropy(20),
        )
        .unwrap();
        import.builder.accept_manifest(node).unwrap();
        import.binding.status.pieces = 2;
    }
    import.binding.status.revision = RecordRevision::from_u64(u64::from(stage) + 1).unwrap();
    import.refresh();
    assert!(import.consistent());
    import
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn import_codec_binds_index_key_input_tree_progress_and_the_last_acknowledged_prefix() {
    for stage in 0..=4 {
        let import = state(stage);
        let bytes = Zeroizing::new(import.to_canonical_bytes());
        assert_eq!(&bytes[..2], &[0x86, 1]);
        let decoded = FileImport::from_canonical_bytes(&bytes).unwrap();
        assert!(Zeroizing::new(decoded.to_canonical_bytes()) == bytes);
    }
    let bytes = Zeroizing::new(state(2).to_canonical_bytes());
    for end in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(FileImport::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut unknown = Zeroizing::new(bytes.to_vec());
    unknown[1] = 2;
    assert!(FileImport::from_canonical_bytes(&unknown).is_err());
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(FileImport::from_canonical_bytes(&trailing).is_err());
    for corruption in 0..5 {
        let mut import = FileImport::from_canonical_bytes(&bytes).unwrap();
        match corruption {
            0 => import.binding.status.received += 1,
            1 => import.index = DomainIndexKey::from_bytes(import.index.domain(), [7; 32]),
            2 => import.receipt.as_mut().unwrap().offset = 1,
            3 => import.builder = ManifestBuilder::new(AccessDomainId::from_bytes([8; 32])),
            _ => import.binding.status.pieces = import.binding.status.revision.get(),
        }
        assert!(
            FileImport::from_canonical_bytes(&Zeroizing::new(import.to_canonical_bytes())).is_err()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn import_directory_requires_ordered_progress_and_the_exact_published_piece_not_just_a_root_id() {
    let mut binding = import().binding;
    let mut work = WorkIndex::default();
    work.update_import(&binding).unwrap();
    assert!(work.update_import(&binding).is_err());
    binding.status.revision = binding.status.revision.next().unwrap();
    binding.status.received = 1;
    work.update_import(&binding).unwrap();
    binding.status.revision = binding.status.revision.next().unwrap();
    binding.status.phase = FileImportPhase::Closing;
    binding.status.ready = true;
    work.update_import(&binding).unwrap();
    let mut next = binding.clone();
    next.status.revision = next.status.revision.next().unwrap();
    next.status.incorporated = 1;
    next.status.pieces = 1;
    assert!(work.update_import(&next).is_err());
    let piece = WorkBinding {
        subject: binding.subject,
        id: ObjectWorkId::for_file_import(binding.status.id, 0),
        target: binding.status.target,
        base: None,
        object: ObjectId::from_bytes([9; 32]),
        length: 1,
    };
    work.stage(&piece).unwrap();
    assert!(work.update_import(&next).is_err());
    work.complete(&piece).unwrap();
    work.update_import(&next).unwrap();
    assert!(work.update_import(&binding).is_err());
    let mut done = next.clone();
    done.status.revision = done.status.revision.next().unwrap();
    done.status.phase = FileImportPhase::Constructed;
    done.status.ready = false;
    done.status.root = Some(ObjectId::from_bytes([10; 32]));
    done.status.pieces = 2;
    let root = WorkBinding {
        id: ObjectWorkId::for_file_import(binding.status.id, 1),
        object: done.status.root.unwrap(),
        length: 128,
        ..piece
    };
    work.stage(&root).unwrap();
    assert!(work.update_import(&done).is_err());
    work.complete(&root).unwrap();
    let mut wrong = done.clone();
    wrong.status.root = Some(ObjectId::from_bytes([11; 32]));
    assert!(work.update_import(&wrong).is_err());
    work.update_import(&done).unwrap();
    assert_eq!(work.imports.next_pending(binding.subject), None);
    let mut reopened = done.clone();
    reopened.status.revision = reopened.status.revision.next().unwrap();
    reopened.status.phase = FileImportPhase::Receiving;
    reopened.status.root = None;
    assert!(work.update_import(&reopened).is_err());
    assert_eq!(
        work.imports
            .get(done.subject, done.status.id)
            .unwrap()
            .status,
        done.status
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_input_origins_are_closed_and_range_provenance_cannot_drift_during_progress() {
    let base =
        FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([0x93; 32])));
    let whole = FileImportOrigin::Whole { base: Some(base) };
    let range = FileImportOrigin::ByteRange {
        base,
        start: 1_u64 << 63,
        end: u64::MAX,
    };
    let identity = "93".repeat(32);
    for (origin, expected) in [
        (FileImportOrigin::Whole { base: None }, "8200f6".to_owned()),
        (whole.clone(), format!("82005820{identity}")),
        (
            range.clone(),
            format!("84015820{identity}1b80000000000000001bffffffffffffffff"),
        ),
        (
            FileImportOrigin::ByteRange {
                base,
                start: 0,
                end: 0,
            },
            format!("84015820{identity}0000"),
        ),
    ] {
        let bytes = origin.to_canonical_bytes();
        assert_eq!(hex::encode(&bytes), expected);
        assert_eq!(FileImportOrigin::from_canonical_bytes(&bytes), Ok(origin));
    }
    assert_eq!(range.base(), Some(base));
    assert_eq!(range.range(), Some(1_u64 << 63..u64::MAX));
    assert_eq!(whole.range(), None);
    let bytes = range.to_canonical_bytes();
    for end in 0..bytes.len() {
        assert!(FileImportOrigin::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for prefix in [[0x83, 1], [0x84, 2], [0x82, 1], [0x84, 0]] {
        let mut bad = bytes.clone();
        bad[..2].copy_from_slice(&prefix);
        assert!(FileImportOrigin::from_canonical_bytes(&bad).is_err());
    }
    for invalid in [
        vec![0x84, 1, 0xf6, 0, 0],
        FileImportOrigin::ByteRange {
            base,
            start: 2,
            end: 1,
        }
        .to_canonical_bytes(),
        [bytes.as_slice(), &[0]].concat(),
    ] {
        assert!(FileImportOrigin::from_canonical_bytes(&invalid).is_err());
    }
    let mut original = import();
    original.binding.status.origin = range.clone();
    let bytes = Zeroizing::new(original.to_canonical_bytes());
    let mut original = FileImport::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(original.binding.status.origin, range);
    let mut work = WorkIndex::default();
    work.update_import(&original.binding).unwrap();
    original.binding.status.revision = RecordRevision::FIRST.next().unwrap();
    original.binding.status.received = 1;
    for changed in [
        whole,
        FileImportOrigin::ByteRange {
            base,
            start: 1_u64 << 63,
            end: u64::MAX - 1,
        },
        FileImportOrigin::ByteRange {
            base,
            start: (1_u64 << 63) + 1,
            end: u64::MAX,
        },
    ] {
        original.binding.status.origin = changed;
        assert!(work.update_import(&original.binding).is_err());
    }
    original.binding.status.origin = range.clone();
    work.update_import(&original.binding).unwrap();

    let v1 = FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([0x11; 32])));
    let v2 = FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([0x22; 32])));
    let merge = FileImportOrigin::WholeMerge {
        parents: protocol_types::CanonicalSet::new(vec![v2, v1, v1]),
    };
    assert_eq!(merge.base(), None);
    assert_eq!(merge.range(), None);
    assert_eq!(merge.parents(), Some([v1, v2].as_slice()));
    let encoded = merge.to_canonical_bytes();
    assert_eq!(FileImportOrigin::from_canonical_bytes(&encoded), Ok(merge));
    let empty_merge = FileImportOrigin::WholeMerge {
        parents: protocol_types::CanonicalSet::new(Vec::new()),
    };
    assert!(!empty_merge.consistent());
    assert!(FileImportOrigin::from_canonical_bytes(&[0x82, 0x02, 0x80]).is_err());
}
