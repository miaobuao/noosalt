use protocol_crypto::{ObjectBinding, ObjectKey};
use protocol_types::cipher::CipherKind;
use protocol_types::{AccessDomainId, DeviceId, ObjectId, ResourceId, UserId};
use replica_kernel::objects::{ManifestDescriptor, ObjectError};
use zeroize::Zeroizing;

use super::*;

fn checkpoint() -> ReadProgress {
    let domain = AccessDomainId::from_bytes([1; 32]);
    let index = DomainIndexKey::from_bytes(domain, [2; 32]);
    let source = ManifestDescriptor::new(
        ObjectBinding {
            object_id: ObjectId::from_bytes([3; 32]),
            domain_id: domain,
            kind: CipherKind::ManifestBranch,
            plaintext_length: 16,
        },
        ObjectKey::from_bytes([4; 32]),
        0,
        5,
    )
    .unwrap();
    ReadProgress {
        subject: Subject {
            user: UserId::from_bytes([5; 32]),
            device: DeviceId::from_bytes([6; 32]),
        },
        target: ResourceRef {
            domain,
            resource: ResourceId::from_bytes([7; 32]),
        },
        version: FactId::from_object_id(ObjectId::from_bytes([8; 32])),
        reader: FileRangeReader::new(source, &index, 1..4)
            .unwrap()
            .into_checkpoint(),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn read_progress_is_strict_private_data_not_qualifications_or_leases() {
    let checkpoint = checkpoint();
    let bytes = Zeroizing::new(checkpoint.to_canonical_bytes());
    assert_eq!(&bytes[..2], &[0x85, 1]);
    let restored = ReadProgress::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(*Zeroizing::new(restored.to_canonical_bytes()), *bytes);
    assert_eq!(restored.target, checkpoint.target);
    assert_eq!(restored.version, checkpoint.version);
    assert_eq!(restored.reader.range(), 1..4);
    assert_eq!(restored.reader.position(), 1);
    for end in 0..bytes.len() {
        assert!(ReadProgress::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, value) in [(0, 0x84), (1, 2)] {
        let mut bad = Zeroizing::new(bytes.to_vec());
        bad[offset] = value;
        assert!(ReadProgress::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(bytes.to_vec());
    trailing.push(0);
    assert!(ReadProgress::from_canonical_bytes(&trailing).is_err());
    let mut changed = checkpoint;
    changed.target.domain = AccessDomainId::from_bytes([99; 32]);
    assert_eq!(
        ReadProgress::from_canonical_bytes(&Zeroizing::new(changed.to_canonical_bytes())).err(),
        Some(DecodeError::InvalidValue)
    );
    let wrong = DomainIndexKey::from_bytes(restored.target.domain, [99; 32]);
    assert!(matches!(
        FileRangeReader::resume(restored.reader, &wrong),
        Err(ObjectError::FingerprintMismatch)
    ));

    let protected = FileReadCheckpoint {
        protected: EncryptedLocalRecordV1 {
            nonce: protocol_types::cipher::ObjectNonce::from_bytes([10; 24]),
            ciphertext: vec![11; 16],
        },
    };
    let bytes = protected.to_canonical_bytes();
    assert_eq!(&bytes[..2], &[0x82, 1]);
    assert_eq!(
        FileReadCheckpoint::from_canonical_bytes(&bytes)
            .unwrap()
            .to_canonical_bytes(),
        bytes
    );
    for end in 0..bytes.len() {
        assert!(FileReadCheckpoint::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x83), (1, 2)] {
        let mut bad = bytes.clone();
        bad[offset] = byte;
        assert!(FileReadCheckpoint::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(FileReadCheckpoint::from_canonical_bytes(&trailing).is_err());
}
