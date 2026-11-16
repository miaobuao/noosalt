use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_inventory_requires_actual_complete_validation_even_for_empty_content() {
    let index = index();
    let mut entropy = Entropy(0x40);
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::EmptyRoot,
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    assert!(matches!(
        FileBodyClosureValidation::new(copy_private(&root.descriptor), &index)
            .unwrap()
            .finish(),
        Err(ObjectError::IncompleteValidation)
    ));
    let mut validation = FileBodyClosureValidation::new(root.descriptor, &index).unwrap();
    let expected = validation.next_object().unwrap();
    let mut wrong = root.object.clone();
    wrong.ciphertext[0] ^= 1;
    assert!(validation.supply(&wrong).is_err());
    assert_eq!(validation.next_object(), Some(expected));
    validation.supply(&root.object).unwrap();
    assert!(validation.next_object().is_none());
    assert_eq!(
        validation.supply(&root.object),
        Err(ObjectError::ValidationComplete)
    );
    let proof = validation.finish().unwrap();
    assert_eq!(proof.objects().as_slice(), &[root.object.id()]);
    assert_eq!(proof.body().validated_contexts(), 1);
    assert_eq!(proof.body().root().content_length(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_inventory_never_treats_a_repeated_id_as_a_validated_private_context() {
    let index = index();
    let mut entropy = Entropy(0x40);
    let chunk = seal_chunk(&index, b"abc", &mut entropy).unwrap();
    for fault in 0..3 {
        let second = ChunkDescriptor::new(
            chunk.descriptor.binding(),
            ObjectKey::from_bytes(if fault == 1 {
                [0xff; 32]
            } else {
                *chunk.descriptor.key().expose_secret()
            }),
            if fault == 2 {
                index.fingerprint(b"bad")
            } else {
                chunk.descriptor.fingerprint()
            },
        )
        .unwrap();
        let root = seal_manifest(
            DOMAIN,
            &ManifestNode::Leaf(vec![copy_private(&chunk.descriptor), second]),
            ManifestPosition::Root,
            &mut entropy,
        )
        .unwrap();
        let mut validation = FileBodyClosureValidation::new(root.descriptor, &index).unwrap();
        validation.supply(&root.object).unwrap();
        validation.supply(&chunk.object).unwrap();
        if fault == 0 {
            let proof = validation.finish().unwrap();
            assert_eq!(
                proof.objects(),
                &CanonicalSet::new(vec![root.object.id(), chunk.object.id()])
            );
            assert_eq!(proof.body().validated_contexts(), 2);
            assert_eq!(proof.body().root().content_length(), 6);
        } else {
            assert_eq!(
                validation.next_object().unwrap().object_id,
                chunk.object.id()
            );
            assert_eq!(
                validation.supply(&chunk.object),
                Err(if fault == 1 {
                    ObjectError::Crypto(CryptoError::AuthenticationFailed)
                } else {
                    ObjectError::FingerprintMismatch
                })
            );
            assert!(matches!(
                validation.finish(),
                Err(ObjectError::IncompleteValidation)
            ));
        }
    }
}
