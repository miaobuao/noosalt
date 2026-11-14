use resource_crypto::{CryptoError, PhaseSecret, open_fact_metadata, seal_fact_metadata};
use resource_types::cipher::ObjectNonce;
use resource_types::codec::{DecodeError, WireValue};
use resource_types::fact::{EncryptedFactMetadataV1, FactContextV1};
use resource_types::*;

use super::support::{FailingEntropy, TestEntropy};

fn context() -> FactContextV1 {
    FactContextV1 {
        domain: AccessDomainId::from_bytes([0x41; 32]),
        resource: ResourceId::from_bytes([0x42; 32]),
        profile: ProtocolProfileId::from_bytes([0x43; 32]),
        author: DeviceRef {
            subject: Subject {
                user: UserId::from_bytes([0x44; 32]),
                device: DeviceId::from_bytes([0x45; 32]),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([0x46; 32])),
        },
        policy: DomainControlId::from_object_id(ObjectId::from_bytes([0x47; 32])),
        parents: CanonicalSet::new(vec![
            FactId::from_object_id(ObjectId::from_bytes([0x48; 32])),
            FactId::from_object_id(ObjectId::from_bytes([0x49; 32])),
        ]),
        kind: ResourceKind::Directory,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_matches_independent_cbor_hkdf_and_libsodium_and_has_one_strict_wire_shape() {
    let secret = PhaseSecret::from_bytes([0x51; 32]);
    let encrypted = seal_fact_metadata(
        &secret,
        context(),
        b"metadata\0\xff",
        &mut TestEntropy(0x61),
    )
    .unwrap();
    let expected = hex::decode(include_str!("../vectors/fact_metadata.v1.hex").trim()).unwrap();
    assert_eq!(encrypted.to_canonical_bytes(), expected);
    assert_eq!(
        EncryptedFactMetadataV1::from_canonical_bytes(&expected),
        Ok(encrypted.clone())
    );
    assert_eq!(
        open_fact_metadata(&secret, &encrypted).unwrap().as_bytes(),
        b"metadata\0\xff"
    );
    for end in 0..expected.len() {
        assert!(EncryptedFactMetadataV1::from_canonical_bytes(&expected[..end]).is_err());
    }
    for (offset, replacement) in [
        (0, 0x83),
        (1, 0x85),
        (2, 0x89),
        (3, 2),
        (2 + context().to_canonical_bytes().len(), 2),
    ] {
        let mut changed = expected.clone();
        changed[offset] = replacement;
        assert!(EncryptedFactMetadataV1::from_canonical_bytes(&changed).is_err());
    }
    let mut noncanonical = expected.clone();
    noncanonical.splice(3..4, [0x18, 1]);
    assert_eq!(
        EncryptedFactMetadataV1::from_canonical_bytes(&noncanonical),
        Err(DecodeError::NonCanonical)
    );
    let mut trailing = expected;
    trailing.push(0);
    assert_eq!(
        EncryptedFactMetadataV1::from_canonical_bytes(&trailing),
        Err(DecodeError::TrailingData)
    );
    for length in [0, 11, u64::MAX - 15, u64::MAX] {
        let mut malformed = encrypted.clone();
        malformed.header.plaintext_length = length;
        assert_eq!(
            EncryptedFactMetadataV1::from_canonical_bytes(&malformed.to_canonical_bytes()),
            Err(DecodeError::InvalidValue)
        );
        assert!(matches!(
            open_fact_metadata(&secret, &malformed),
            Err(CryptoError::InvalidCipherObject)
        ));
    }
    let mut short = encrypted;
    short.ciphertext.truncate(15);
    assert!(matches!(
        open_fact_metadata(&secret, &short),
        Err(CryptoError::InvalidCipherObject)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_authenticates_every_public_context_field_nonce_ciphertext_and_phase_material() {
    let secret = PhaseSecret::from_bytes([0x51; 32]);
    let encrypted = seal_fact_metadata(
        &secret,
        context(),
        b"metadata\0\xff",
        &mut TestEntropy(0x61),
    )
    .unwrap();
    for field in 0..10 {
        let mut changed = encrypted.clone();
        let context = &mut changed.header.context;
        match field {
            0 => context.domain = AccessDomainId::from_bytes([0x71; 32]),
            1 => context.resource = ResourceId::from_bytes([0x71; 32]),
            2 => context.profile = ProtocolProfileId::from_bytes([0x71; 32]),
            3 => context.author.subject.user = UserId::from_bytes([0x71; 32]),
            4 => context.author.subject.device = DeviceId::from_bytes([0x71; 32]),
            5 => {
                context.author.control =
                    UserControlId::from_object_id(ObjectId::from_bytes([0x71; 32]))
            }
            6 => context.policy = DomainControlId::from_object_id(ObjectId::from_bytes([0x71; 32])),
            7 => context.parents = CanonicalSet::new(vec![]),
            8 => context.kind = ResourceKind::File,
            _ => {
                let mut nonce = *changed.header.nonce.as_bytes();
                nonce[23] ^= 1;
                changed.header.nonce = ObjectNonce::from_bytes(nonce);
            }
        }
        assert!(matches!(
            open_fact_metadata(&secret, &changed),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
    for byte in 0..encrypted.ciphertext.len() {
        let mut changed = encrypted.clone();
        changed.ciphertext[byte] ^= 1;
        assert!(matches!(
            open_fact_metadata(&secret, &changed),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
    assert!(matches!(
        open_fact_metadata(&PhaseSecret::from_bytes([0x52; 32]), &encrypted),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_encryption_uses_fresh_nonce_fails_closed_on_entropy_and_accepts_empty_payloads() {
    let secret = PhaseSecret::from_bytes([0x51; 32]);
    let mut entropy = TestEntropy(0x61);
    let original = seal_fact_metadata(&secret, context(), b"", &mut entropy).unwrap();
    let next = seal_fact_metadata(&secret, context(), b"", &mut entropy).unwrap();
    assert_ne!(original, next);
    assert_eq!(original.ciphertext.len(), 16);
    assert!(
        open_fact_metadata(&secret, &original)
            .unwrap()
            .as_bytes()
            .is_empty()
    );
    assert!(
        open_fact_metadata(&secret, &next)
            .unwrap()
            .as_bytes()
            .is_empty()
    );
    assert_eq!(
        seal_fact_metadata(&secret, context(), b"", &mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    );
}
