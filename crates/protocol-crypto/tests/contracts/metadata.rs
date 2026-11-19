use std::cell::Cell;

use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, DeviceSigningPurpose, PhaseSecret,
    open_fact_metadata, open_signed_fact_metadata, seal_fact_metadata, sign_fact_envelope,
    verify_fact_envelope,
};
use protocol_types::cipher::ObjectNonce;
use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::fact::{EncryptedFactMetadataV1, FactContextV1, SignedFactEnvelopeV1};
use protocol_types::*;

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

fn signed_metadata() -> SignedFactEnvelopeV1 {
    let key = DeviceSigningKey::generate(&mut TestEntropy(0x55)).unwrap();
    let mut context = context();
    context.author.subject.device = key.device_id();
    let encrypted = seal_fact_metadata(
        &PhaseSecret::from_bytes([0x51; 32]),
        context,
        b"metadata\0\xff",
        &mut TestEntropy(0x61),
    )
    .unwrap();
    sign_fact_envelope(encrypted, &key).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_metadata_keeps_the_independent_node_author_envelope_and_has_no_plaintext_codec() {
    let envelope = signed_metadata();
    let expected =
        hex::decode(include_str!("../vectors/signed_fact_envelope.v1.hex").trim()).unwrap();
    assert_eq!(envelope.to_canonical_bytes(), expected);
    assert_eq!(
        SignedFactEnvelopeV1::from_canonical_bytes(&expected),
        Ok(envelope.clone())
    );
    verify_fact_envelope(&envelope).unwrap();
    assert_eq!(
        open_signed_fact_metadata(&PhaseSecret::from_bytes([0x51; 32]), &envelope)
            .unwrap()
            .as_bytes(),
        b"metadata\0\xff"
    );
    for end in 0..expected.len() {
        assert!(SignedFactEnvelopeV1::from_canonical_bytes(&expected[..end]).is_err());
    }
    let mut trailing = expected;
    trailing.push(0);
    assert_eq!(
        SignedFactEnvelopeV1::from_canonical_bytes(&trailing),
        Err(DecodeError::TrailingData)
    );
    let mut decoded_unverified = envelope;
    decoded_unverified.signature = Ed25519Signature::from_bytes([0; 64]);
    assert_eq!(
        SignedFactEnvelopeV1::from_canonical_bytes(&decoded_unverified.to_canonical_bytes()),
        Ok(decoded_unverified.clone())
    );
    assert!(matches!(
        verify_fact_envelope(&decoded_unverified),
        Err(CryptoError::InvalidSignature)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signing_sees_only_complete_ciphertext_and_rejects_mismatched_or_malformed_inputs_before_signing()
{
    struct InspectSigner {
        key: DeviceSigningKey,
        calls: Cell<usize>,
        fail: bool,
    }
    impl DeviceSigner for InspectSigner {
        fn device_id(&self) -> DeviceId {
            self.key.device_id()
        }
        fn sign_device(
            &self,
            purpose: DeviceSigningPurpose,
            bytes: &[u8],
        ) -> Result<Ed25519Signature, CryptoError> {
            self.calls.set(self.calls.get() + 1);
            assert_eq!(purpose, DeviceSigningPurpose::ContentFact);
            let encrypted = EncryptedFactMetadataV1::from_canonical_bytes(bytes).unwrap();
            assert_eq!(encrypted.ciphertext.len(), b"metadata\0\xff".len() + 16);
            assert!(!bytes.windows(10).any(|window| window == b"metadata\0\xff"));
            if self.fail {
                return Err(CryptoError::InvalidSignature);
            }
            self.key.sign_device(purpose, bytes)
        }
    }
    let mut signer = InspectSigner {
        key: DeviceSigningKey::generate(&mut TestEntropy(0x55)).unwrap(),
        calls: Cell::new(0),
        fail: false,
    };
    let original = signed_metadata();
    let mut wrong_author = original.encrypted.clone();
    wrong_author.header.context.author.subject.device = DeviceId::from_bytes([0x71; 32]);
    assert_eq!(
        sign_fact_envelope(wrong_author, &signer),
        Err(CryptoError::SigningKeyMismatch)
    );
    let mut malformed = original.encrypted.clone();
    malformed.ciphertext.pop();
    assert_eq!(
        sign_fact_envelope(malformed, &signer),
        Err(CryptoError::InvalidCipherObject)
    );
    assert_eq!(signer.calls.get(), 0);
    assert_eq!(
        sign_fact_envelope(original.encrypted.clone(), &signer),
        Ok(original.clone())
    );
    assert_eq!(signer.calls.get(), 1);
    signer.fail = true;
    assert_eq!(
        sign_fact_envelope(original.encrypted, &signer),
        Err(CryptoError::InvalidSignature)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signature_authentication_precedes_decryption_and_binds_full_ciphertext_and_header() {
    let original = signed_metadata();
    for field in 0..12 {
        let mut changed = original.clone();
        let header = &mut changed.encrypted.header;
        match field {
            0 => header.context.domain = AccessDomainId::from_bytes([0x71; 32]),
            1 => header.context.resource = ResourceId::from_bytes([0x71; 32]),
            2 => header.context.profile = ProtocolProfileId::from_bytes([0x71; 32]),
            3 => header.context.author.subject.user = UserId::from_bytes([0x71; 32]),
            4 => {
                header.context.author.control =
                    UserControlId::from_object_id(ObjectId::from_bytes([0x71; 32]))
            }
            5 => {
                header.context.policy =
                    DomainControlId::from_object_id(ObjectId::from_bytes([0x71; 32]))
            }
            6 => header.context.parents = CanonicalSet::new(vec![]),
            7 => header.context.kind = ResourceKind::File,
            8 => header.nonce = ObjectNonce::from_bytes([0x71; 24]),
            9 => changed.encrypted.ciphertext[0] ^= 1,
            10 => {
                *changed.encrypted.ciphertext.last_mut().unwrap() ^= 1;
            }
            _ => changed.signature = Ed25519Signature::from_bytes([0; 64]),
        }
        assert!(matches!(
            open_signed_fact_metadata(&PhaseSecret::from_bytes([0x52; 32]), &changed),
            Err(CryptoError::InvalidSignature)
        ));
    }
    let mut wrong_purpose = original.clone();
    let key = DeviceSigningKey::generate(&mut TestEntropy(0x55)).unwrap();
    wrong_purpose.signature = key
        .sign_device(
            DeviceSigningPurpose::DomainRequest,
            &original.encrypted.to_canonical_bytes(),
        )
        .unwrap();
    assert!(matches!(
        verify_fact_envelope(&wrong_purpose),
        Err(CryptoError::InvalidSignature)
    ));
    let mut wrong_message = original.clone();
    wrong_message.signature = key
        .sign_device(
            DeviceSigningPurpose::ContentFact,
            &original.encrypted.header.to_canonical_bytes(),
        )
        .unwrap();
    assert!(matches!(
        verify_fact_envelope(&wrong_message),
        Err(CryptoError::InvalidSignature)
    ));
    assert!(matches!(
        open_signed_fact_metadata(&PhaseSecret::from_bytes([0x52; 32]), &original),
        Err(CryptoError::AuthenticationFailed)
    ));
}
