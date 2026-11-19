use protocol_crypto::{CryptoError, ObjectKey, open_object, seal_object};
use protocol_types::cipher::{CipherKind, CipherObjectV1, ObjectNonce};
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, CanonicalSet};

use super::support::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn frozen_cipher_objects_match_independent_aead_and_hash_vectors() {
    // Independent CBOR, libsodium AEAD and noble-hashes BLAKE3 vectors.
    // Branch plaintext is a cipher test message, not a validated file manifest.
    for (kind, plaintext, children, fixture, expected_id) in [
        (
            CipherKind::DataChunk,
            &b"data\0\xff"[..],
            vec![],
            include_str!("../vectors/data_chunk.v1.hex"),
            "1caa66b82017a0634d9d418f06995b22eaeeabbd0ac6687e927162c777f807bf",
        ),
        (
            CipherKind::ManifestBranch,
            &b"branch\0\xfe"[..],
            vec![object_id(0x31), object_id(0x30)],
            include_str!("../vectors/manifest_branch.v1.hex"),
            "805c1ff32b3743399da5abdd711070a8bc0697bb701ea5b62b68d199b0955fd8",
        ),
    ] {
        let mut entropy = TestEntropy(0x70);
        let sealed = seal_object(
            AccessDomainId::from_bytes([0x11; 32]),
            kind,
            CanonicalSet::new(children),
            plaintext,
            &mut entropy,
        )
        .unwrap();
        assert_eq!(entropy.0, 0x72);
        assert_eq!(sealed.key.expose_secret(), &[0x70; 32]);
        assert_eq!(sealed.object.header.nonce.as_bytes(), &[0x71; 24]);
        let bytes = hex::decode(fixture.trim()).unwrap();
        assert_eq!(sealed.object.to_canonical_bytes(), bytes);
        assert_eq!(hex::encode(sealed.object.id().as_bytes()), expected_id);
        let decoded = CipherObjectV1::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded, sealed.object);
        assert_eq!(
            open_object(&decoded, binding(&decoded), &sealed.key)
                .unwrap()
                .as_bytes(),
            plaintext
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn file_bytes_are_opaque_including_empty_and_non_utf8_payloads() {
    let all_bytes: Vec<_> = (0..=u8::MAX).collect();
    let mut entropy = TestEntropy(0x70);
    for plaintext in [&[][..], all_bytes.as_slice()] {
        let sealed = seal_object(
            AccessDomainId::from_bytes([0x11; 32]),
            CipherKind::DataChunk,
            CanonicalSet::new(vec![]),
            plaintext,
            &mut entropy,
        )
        .unwrap();
        assert_eq!(
            open_object(&sealed.object, binding(&sealed.object), &sealed.key)
                .unwrap()
                .as_bytes(),
            plaintext,
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identical_plaintext_gets_fresh_keys_nonces_and_storage_identities() {
    let mut entropy = TestEntropy(0x70);
    let first = seal_object(
        AccessDomainId::from_bytes([0x11; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"same bytes",
        &mut entropy,
    )
    .unwrap();
    let second = seal_object(
        AccessDomainId::from_bytes([0x11; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"same bytes",
        &mut entropy,
    )
    .unwrap();
    assert_eq!(entropy.0, 0x74);
    assert_ne!(first.key.expose_secret(), second.key.expose_secret());
    assert_ne!(first.object.header.nonce, second.object.header.nonce);
    assert_ne!(first.object.id(), second.object.id());
    for _ in 0..2 {
        assert_eq!(
            open_object(&first.object, binding(&first.object), &first.key)
                .unwrap()
                .as_bytes(),
            b"same bytes"
        );
    }
    assert!(matches!(
        open_object(&first.object, binding(&first.object), &second.key),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_ciphertext_and_tag_byte_is_authenticated_even_after_rehashing() {
    let bytes = hex::decode(include_str!("../vectors/data_chunk.v1.hex").trim()).unwrap();
    let original = CipherObjectV1::from_canonical_bytes(&bytes).unwrap();
    let key = ObjectKey::from_bytes([0x70; 32]);
    for index in 0..original.ciphertext.len() {
        let mut changed = original.clone();
        changed.ciphertext[index] ^= 1;
        assert!(matches!(
            open_object(&changed, binding(&original), &key),
            Err(CryptoError::ObjectMismatch)
        ));
        assert!(matches!(
            open_object(&changed, binding(&changed), &key),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn aad_binds_type_domain_length_children_and_nonce() {
    let original = CipherObjectV1::from_canonical_bytes(
        &hex::decode(include_str!("../vectors/manifest_branch.v1.hex").trim()).unwrap(),
    )
    .unwrap();
    let key = ObjectKey::from_bytes([0x70; 32]);
    for field in 0..5 {
        let mut changed = original.clone();
        match field {
            0 => {
                changed.header.kind = CipherKind::DataChunk;
                changed.header.storage_children = CanonicalSet::new(vec![]);
            }
            1 => changed.header.domain_id = AccessDomainId::from_bytes([0x99; 32]),
            2 => {
                changed.header.plaintext_length += 1;
                changed.ciphertext.push(0);
            }
            3 => changed.header.storage_children = CanonicalSet::new(vec![object_id(0x99)]),
            _ => changed.header.nonce = ObjectNonce::from_bytes([0x99; 24]),
        }
        // Even replacing the expected hash and context cannot forge the AEAD.
        assert!(
            matches!(
                open_object(&changed, binding(&changed), &key),
                Err(CryptoError::AuthenticationFailed)
            ),
            "field {field}"
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn descriptor_context_and_key_are_not_inferred_from_the_cipher_object() {
    let sealed = seal_object(
        AccessDomainId::from_bytes([0x11; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"data",
        &mut TestEntropy(0x70),
    )
    .unwrap();
    let expected = binding(&sealed.object);
    for (changed, error) in [
        (
            protocol_crypto::ObjectBinding {
                object_id: object_id(0x99),
                ..expected
            },
            CryptoError::ObjectMismatch,
        ),
        (
            protocol_crypto::ObjectBinding {
                domain_id: AccessDomainId::from_bytes([0x99; 32]),
                ..expected
            },
            CryptoError::DomainMismatch,
        ),
        (
            protocol_crypto::ObjectBinding {
                kind: CipherKind::ManifestBranch,
                ..expected
            },
            CryptoError::ObjectMismatch,
        ),
        (
            protocol_crypto::ObjectBinding {
                plaintext_length: expected.plaintext_length + 1,
                ..expected
            },
            CryptoError::ObjectMismatch,
        ),
    ] {
        assert!(
            matches!(open_object(&sealed.object, changed, &sealed.key), Err(actual) if actual == error)
        );
    }
    assert!(matches!(
        open_object(&sealed.object, expected, &ObjectKey::from_bytes([0x99; 32])),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn malformed_lengths_and_data_children_fail_before_decryption() {
    let sealed = seal_object(
        AccessDomainId::from_bytes([0x11; 32]),
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"data",
        &mut TestEntropy(0x70),
    )
    .unwrap();
    for length in [0, 3, 5, u64::MAX] {
        let mut changed = sealed.object.clone();
        changed.header.plaintext_length = length;
        assert!(matches!(
            open_object(&changed, binding(&changed), &sealed.key),
            Err(CryptoError::InvalidCipherObject)
        ));
    }
    let mut changed = sealed.object.clone();
    changed.ciphertext.clear();
    assert!(matches!(
        open_object(&changed, binding(&changed), &sealed.key),
        Err(CryptoError::InvalidCipherObject)
    ));
    changed = sealed.object;
    changed.header.storage_children = CanonicalSet::new(vec![object_id(0x99)]);
    assert!(matches!(
        open_object(&changed, binding(&changed), &sealed.key),
        Err(CryptoError::InvalidCipherObject)
    ));
    // Invalid data topology is rejected without consulting the entropy port.
    assert!(matches!(
        seal_object(
            changed.header.domain_id,
            CipherKind::DataChunk,
            changed.header.storage_children,
            b"data",
            &mut FailingEntropy(0)
        ),
        Err(CryptoError::InvalidCipherObject)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn failure_of_either_entropy_request_produces_no_cipher_object() {
    for fail_on in [1, 2] {
        let mut entropy = FailingEntropy(fail_on);
        assert!(matches!(
            seal_object(
                AccessDomainId::from_bytes([0x11; 32]),
                CipherKind::DataChunk,
                CanonicalSet::new(vec![]),
                b"data",
                &mut entropy
            ),
            Err(CryptoError::EntropyUnavailable)
        ));
        assert_eq!(entropy.0, 0);
    }
}
