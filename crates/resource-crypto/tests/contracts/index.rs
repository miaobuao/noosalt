use resource_crypto::{CryptoError, DomainIndexKey};
use resource_types::AccessDomainId;

use super::support::{FailingEntropy, TestEntropy};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_fingerprints_match_independent_vectors_and_bind_key_domain_and_bytes() {
    let domain = AccessDomainId::from_bytes([0x42; 32]);
    let key = DomainIndexKey::from_bytes(domain, [0x31; 32]);
    assert_eq!(key.chunking_seed(), 0xcbf831eda2ea8f67);
    assert_ne!(
        key.chunking_seed(),
        DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0x43; 32]), [0x31; 32])
            .chunking_seed()
    );
    assert_ne!(
        key.chunking_seed(),
        DomainIndexKey::from_bytes(domain, [0x32; 32]).chunking_seed()
    );
    // Independently computed with noble-hashes BLAKE3 and a big-endian u64 length.
    for (plaintext, expected) in [
        (
            &[][..],
            "085b9197135d331e8a568114d3ee1deecb72bec3d927a8d5c6271bfd7a42a9e5",
        ),
        (
            &[0, 255, 1, 128][..],
            "380b720d2d629d43abeaa83afdd66cf34cb4d5fd4aeb35fcdfba7edb7bc17b4e",
        ),
    ] {
        let fingerprint = key.fingerprint(plaintext);
        assert_eq!(hex::encode(fingerprint.as_bytes()), expected);
        assert!(key.verify(plaintext, fingerprint));
        assert!(!DomainIndexKey::from_bytes(domain, [0x32; 32]).verify(plaintext, fingerprint));
        assert!(
            !DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0x43; 32]), [0x31; 32])
                .verify(plaintext, fingerprint)
        );
        let mut changed = plaintext.to_vec();
        changed.push(0);
        assert!(!key.verify(&changed, fingerprint));
    }
    assert!(matches!(
        DomainIndexKey::generate(domain, &mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    ));
    let generated = DomainIndexKey::generate(domain, &mut TestEntropy(0x31)).unwrap();
    assert_eq!(generated.domain(), domain);
    assert_eq!(generated.expose_secret(), key.expose_secret());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn stable_index_commitment_matches_independent_vector_and_is_domain_and_key_bound() {
    let domain = AccessDomainId::from_bytes([0x42; 32]);
    let key = DomainIndexKey::from_bytes(domain, [0x31; 32]);
    // Independently computed using noble-hashes keyed BLAKE3.
    assert_eq!(
        hex::encode(key.commitment().as_bytes()),
        "1c559d5007cc21aa1528285259317c8fd53fb7927cc0ec696106a3427c75ce39"
    );
    assert!(key.verify_commitment(key.commitment()));
    assert!(!DomainIndexKey::from_bytes(domain, [0x32; 32]).verify_commitment(key.commitment()));
    assert!(
        !DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0x43; 32]), [0x31; 32])
            .verify_commitment(key.commitment())
    );
}
