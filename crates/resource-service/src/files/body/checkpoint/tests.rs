use resource_core::DeviceRef;
use resource_core::files::{FileVersion, ResourceFact};
use resource_core::objects::ManifestDescriptor;
use resource_crypto::{ObjectBinding, ObjectKey};
use resource_types::cipher::{CipherKind, ObjectNonce};
use resource_types::{
    AccessDomainId, DeviceId, DomainControlId, Ed25519Signature, ObjectId, ProtocolProfileId,
    ResourceId, UserControlId, UserId,
};
use zeroize::Zeroizing;

use super::*;

fn progress() -> CommitProgress {
    let domain = AccessDomainId::from_bytes([1; 32]);
    let source = ManifestDescriptor::new(
        ObjectBinding {
            object_id: ObjectId::from_bytes([2; 32]),
            domain_id: domain,
            kind: CipherKind::ManifestBranch,
            plaintext_length: 16,
        },
        ObjectKey::from_bytes([3; 32]),
        0,
        4,
    )
    .unwrap();
    let key = DomainIndexKey::from_bytes(domain, [4; 32]);
    let subject = Subject {
        user: UserId::from_bytes([5; 32]),
        device: DeviceId::from_bytes([6; 32]),
    };
    let content = FileContentRef::new(source).unwrap();
    CommitProgress {
        operation: OperationId::from_bytes([7; 32]),
        subject,
        // Codec data only. A zero signature is not authentication and cannot
        // match a real reauthorized operation in the service recovery path.
        fact: SignedResourceFact {
            body: ResourceFact {
                domain,
                resource: ResourceId::from_bytes([8; 32]),
                profile: ProtocolProfileId::from_bytes([9; 32]),
                author: DeviceRef {
                    subject,
                    control: UserControlId::from_object_id(ObjectId::from_bytes([10; 32])),
                },
                policy: DomainControlId::from_object_id(ObjectId::from_bytes([11; 32])),
                parents: CanonicalSet::new(vec![]),
                metadata: ResourceMetadata::File(FileVersion {
                    content: content.clone(),
                    adopted_from: None,
                }),
            },
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        body: FileBodyTraversal::new(content.into_root(), &key)
            .unwrap()
            .into_checkpoint(),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn commit_progress_is_strict_private_data_bound_to_the_full_fact_root_and_subject() {
    let state = progress();
    let encoded = Zeroizing::new(state.to_canonical_bytes());
    assert_eq!(&encoded[..2], &[0x85, 1]);
    let restored = CommitProgress::from_canonical_bytes(&encoded).unwrap();
    assert_eq!(*Zeroizing::new(restored.to_canonical_bytes()), *encoded);
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(CommitProgress::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x84), (1, 2)] {
        let mut bad = Zeroizing::new(encoded.to_vec());
        bad[offset] = byte;
        assert!(CommitProgress::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(encoded.to_vec());
    trailing.push(0);
    assert!(CommitProgress::from_canonical_bytes(&trailing).is_err());
    for corruption in 0..3 {
        let mut changed = progress();
        if corruption == 0 {
            changed.subject.device = DeviceId::from_bytes([99; 32]);
        } else {
            let ResourceMetadata::File(version) = &mut changed.fact.body.metadata else {
                unreachable!()
            };
            let root = version.content.root();
            version.content = FileContentRef::new(
                ManifestDescriptor::new(
                    root.binding(),
                    ObjectKey::from_bytes(if corruption == 1 {
                        [99; 32]
                    } else {
                        *root.key().expose_secret()
                    }),
                    root.height(),
                    root.content_length() + u64::from(corruption == 2),
                )
                .unwrap(),
            )
            .unwrap();
        }
        assert!(
            CommitProgress::from_canonical_bytes(&Zeroizing::new(changed.to_canonical_bytes()))
                .is_err()
        );
    }
    let checkpoint = FileCommitCheckpoint {
        protected: EncryptedLocalRecordV1 {
            nonce: ObjectNonce::from_bytes([12; 24]),
            ciphertext: vec![13; 16],
        },
    };
    let encoded = checkpoint.to_canonical_bytes();
    assert_eq!(&encoded[..2], &[0x82, 1]);
    assert_eq!(
        FileCommitCheckpoint::from_canonical_bytes(&encoded)
            .unwrap()
            .to_canonical_bytes(),
        encoded
    );
    for end in 0..encoded.len() {
        assert!(FileCommitCheckpoint::from_canonical_bytes(&encoded[..end]).is_err());
    }
    let mut changed = encoded;
    changed[1] = 2;
    assert!(FileCommitCheckpoint::from_canonical_bytes(&changed).is_err());
}
