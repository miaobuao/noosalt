use protocol_crypto::{ObjectBinding, ObjectKey};
use protocol_types::cipher::CipherKind;
use protocol_types::codec::{Encoder, WireValue};
use protocol_types::{AccessDomainId, ObjectId};
use replica_kernel::files::{FileContentRef, ResourceMetadata};
use replica_kernel::objects::{ManifestDescriptor, ObjectError};
use zeroize::Zeroizing;

fn root(field: u8) -> ManifestDescriptor {
    ManifestDescriptor::new(
        ObjectBinding {
            object_id: ObjectId::from_bytes([u8::from(field == 1); 32]),
            domain_id: AccessDomainId::from_bytes([u8::from(field == 2); 32]),
            kind: CipherKind::ManifestBranch,
            plaintext_length: 3 + u64::from(field == 3),
        },
        ObjectKey::from_bytes([0x55 + u8::from(field == 4); 32]),
        u64::from(field == 5),
        u64::MAX - u64::from(field == 6),
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_content_shares_secret_ownership_but_compares_the_entire_root_context() {
    let content = FileContentRef::new(root(0)).unwrap();
    let cloned = content.clone();
    assert!(std::ptr::eq(content.root(), cloned.root()));
    assert_eq!(format!("{content:?}"), "FileContentRef(<private>)");
    let bytes = Zeroizing::new(content.to_canonical_bytes());
    assert!(bytes == Zeroizing::new(content.root().to_canonical_bytes()));
    let decoded = FileContentRef::from_canonical_bytes(&bytes).unwrap();
    assert!(!std::ptr::eq(content.root(), decoded.root()));
    assert_eq!(content, decoded);
    for field in 1..=6 {
        assert_ne!(content, FileContentRef::new(root(field)).unwrap());
    }
    drop(content);
    assert_eq!(cloned, decoded);
    assert_eq!(cloned.into_root().key().expose_secret(), &[0x55; 32]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn content_rejects_impossible_root_shapes_and_legacy_bare_root_encodings() {
    let descriptor = root(0);
    for (height, length) in [(1, 0), (2, 8191), (u64::MAX, u64::MAX)] {
        let invalid = ManifestDescriptor::new(
            descriptor.binding(),
            ObjectKey::from_bytes([0; 32]),
            height,
            length,
        )
        .unwrap();
        assert!(matches!(
            FileContentRef::new(invalid),
            Err(ObjectError::InvalidDescriptor)
        ));
    }
    let mut legacy = Encoder::default();
    legacy.array(2);
    descriptor.binding().object_id.encode(&mut legacy);
    legacy.unsigned(descriptor.content_length());
    assert!(FileContentRef::from_canonical_bytes(&legacy.into_bytes()).is_err());
    let mut legacy = Encoder::default();
    legacy.array(4);
    legacy.unsigned(0);
    descriptor.binding().object_id.encode(&mut legacy);
    legacy.unsigned(descriptor.content_length());
    legacy.null();
    assert!(ResourceMetadata::from_canonical_bytes(&legacy.into_bytes()).is_err());
}
