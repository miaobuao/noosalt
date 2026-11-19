use protocol_crypto::*;
use protocol_types::codec::WireValue;
use protocol_types::envelope::*;
use protocol_types::*;

use super::support::{FailingEntropy, TestEntropy};

fn context() -> EnvelopeContextV1 {
    EnvelopeContextV1 {
        profile: ProtocolProfileId::from_bytes([1; 32]),
        domain: AccessDomainId::from_bytes([2; 32]),
        phase: u64::MAX,
        plan: KeyContextId::from_bytes([3; 32]),
        purpose: SecretPurpose::DomainPhase,
    }
}

fn recipient(key: &HpkeReceivingKey) -> EnvelopeRecipientV1 {
    EnvelopeRecipientV1 {
        user: UserId::from_bytes([4; 32]),
        device: DeviceId::from_bytes([5; 32]),
        key_id: ReceivingKeyId::from_bytes([6; 32]),
        public_key: key.public_key(),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn phase_secret_commitment_matches_an_independent_context_bound_vector() {
    let secret = PhaseSecret::from_bytes([0x44; 32]);
    let context = context();
    let commitment = secret.commitment(&context);
    // Independently encoded context and noble-hashes keyed BLAKE3.
    assert_eq!(
        hex::encode(commitment.as_bytes()),
        "e9876b0f107ad1088a3afb639136d828f54a43535e412502d90397abc0fad62a"
    );
    assert!(secret.verify_commitment(&context, commitment));
    assert!(secret.same_secret(&PhaseSecret::from_bytes([0x44; 32])));
    let other = PhaseSecret::from_bytes([0x45; 32]);
    assert!(!secret.same_secret(&other));
    assert!(!other.verify_commitment(&context, commitment));
    for mode in 0..5 {
        let mut changed = context.clone();
        match mode {
            0 => changed.profile = ProtocolProfileId::from_bytes([0; 32]),
            1 => changed.domain = AccessDomainId::from_bytes([0; 32]),
            2 => changed.phase -= 1,
            3 => changed.plan = KeyContextId::from_bytes([0; 32]),
            _ => changed.purpose = SecretPurpose::DomainIndex,
        }
        assert!(!secret.verify_commitment(&changed, commitment));
    }
    let encoded = commitment.to_canonical_bytes();
    assert_eq!(&encoded[..2], &[0x58, 32]);
    assert_eq!(
        PhaseSecretCommitment::from_canonical_bytes(&encoded),
        Ok(commitment)
    );
    for end in [0, 1, 2, encoded.len() - 1] {
        assert!(PhaseSecretCommitment::from_canonical_bytes(&encoded[..end]).is_err());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(PhaseSecretCommitment::from_canonical_bytes(&trailing).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_context_recipient_and_ciphertext_field_is_authenticated() {
    let mut entropy = TestEntropy(10);
    let key = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let secret = PhaseSecret::generate(&mut entropy).unwrap();
    let context = context();
    let recipient = recipient(&key);
    let sealed = seal_key_envelope(&context, &recipient, &secret, &mut entropy).unwrap();
    let opened = open_key_envelope(&context, &recipient, &key, &sealed).unwrap();
    assert_eq!(opened.expose_secret(), secret.expose_secret());
    let resealed = seal_key_envelope(&context, &recipient, &secret, &mut entropy).unwrap();
    assert_ne!(sealed.encapsulated_key, resealed.encapsulated_key);
    assert_ne!(sealed.ciphertext, resealed.ciphertext);

    for field in 0..5 {
        let mut changed = context.clone();
        match field {
            0 => changed.profile = ProtocolProfileId::from_bytes([0; 32]),
            1 => changed.domain = AccessDomainId::from_bytes([0; 32]),
            2 => changed.phase -= 1,
            3 => changed.plan = KeyContextId::from_bytes([0; 32]),
            _ => changed.purpose = SecretPurpose::DomainIndex,
        }
        assert!(matches!(
            open_key_envelope(&changed, &recipient, &key, &sealed),
            Err(error) if error == if field == 4 {
                CryptoError::EnvelopeMismatch
            } else {
                CryptoError::AuthenticationFailed
            }
        ));
    }
    for field in 0..4 {
        let mut changed = recipient.clone();
        match field {
            0 => changed.user = UserId::from_bytes([0; 32]),
            1 => changed.device = DeviceId::from_bytes([0; 32]),
            2 => changed.key_id = ReceivingKeyId::from_bytes([0; 32]),
            _ => changed.public_key[0] ^= 1,
        }
        let mut forged = sealed.clone();
        forged.recipient = changed.clone();
        assert!(open_key_envelope(&context, &changed, &key, &forged).is_err());
        assert!(matches!(
            open_key_envelope(&context, &recipient, &key, &forged),
            Err(CryptoError::EnvelopeMismatch)
        ));
    }
    for byte in 0..80 {
        let mut changed = sealed.clone();
        if byte < 32 {
            changed.encapsulated_key[byte] ^= 1;
        } else {
            changed.ciphertext[byte - 32] ^= 1;
        }
        assert!(open_key_envelope(&context, &recipient, &key, &changed).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn low_order_keys_and_entropy_failure_never_produce_envelopes() {
    let mut entropy = TestEntropy(10);
    let key = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let secret = PhaseSecret::generate(&mut entropy).unwrap();
    let mut invalid_recipient = recipient(&key);
    // Representatives with an all-zero DH result must be rejected by the KEM.
    for public_key in [[0; 32], {
        let mut one = [0; 32];
        one[0] = 1;
        one
    }] {
        invalid_recipient.public_key = public_key;
        assert_eq!(
            seal_key_envelope(&context(), &invalid_recipient, &secret, &mut entropy),
            Err(CryptoError::InvalidReceivingKey)
        );
    }
    assert!(matches!(
        HpkeReceivingKey::generate(&mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    ));
    assert!(matches!(
        PhaseSecret::generate(&mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    ));
    assert_eq!(
        seal_key_envelope(
            &context(),
            &invalid_recipient,
            &secret,
            &mut FailingEntropy(1)
        ),
        Err(CryptoError::EntropyUnavailable)
    );
    let valid_recipient = recipient(&key);
    let mut envelope =
        seal_key_envelope(&context(), &valid_recipient, &secret, &mut entropy).unwrap();
    envelope.encapsulated_key = [0; 32];
    assert!(matches!(
        open_key_envelope(&context(), &valid_recipient, &key, &envelope),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn envelope_encoding_is_strict_and_identical_on_native_and_wasm() {
    let mut entropy = TestEntropy(10);
    let key = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let secret = PhaseSecret::generate(&mut entropy).unwrap();
    let recipient = recipient(&key);
    let envelope = seal_key_envelope(&context(), &recipient, &secret, &mut entropy).unwrap();
    let bytes = envelope.to_canonical_bytes();
    assert_eq!(
        EnvelopeContextV1::from_canonical_bytes(&context().to_canonical_bytes()).unwrap(),
        context()
    );
    assert_eq!(
        KeyEnvelopeV1::from_canonical_bytes(&bytes).unwrap(),
        envelope
    );
    assert_eq!(
        hex::encode(&bytes),
        include_str!("../vectors/key_envelope.v1.hex").trim()
    );
    for end in 0..bytes.len() {
        assert!(KeyEnvelopeV1::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut wrong_suite = context().to_canonical_bytes();
    *wrong_suite.last_mut().unwrap() = 2;
    assert!(EnvelopeContextV1::from_canonical_bytes(&wrong_suite).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rfc9180_base_mode_known_answer_uses_the_selected_suite() {
    use ::hpke::{Deserializable, Kem, OpModeR, Serializable};
    type KemImpl = ::hpke::kem::X25519HkdfSha256;
    // First encryption of the CFRG RFC 9180 vector for mode 0, suite (32, 1, 3).
    let vector: std::collections::BTreeMap<_, _> =
        include_str!("../vectors/hpke_rfc9180_base.v1.hex")
            .lines()
            .map(|line| {
                let (key, value) = line.split_once('=').unwrap();
                (key, hex::decode(value).unwrap())
            })
            .collect();
    let (private, public) = KemImpl::derive_keypair(&vector["ikmR"]);
    assert_eq!(public.to_bytes().as_slice(), vector["pkRm"]);
    let encapsulated = <KemImpl as Kem>::EncappedKey::from_bytes(&vector["enc"]).unwrap();
    let opened = ::hpke::single_shot_open::<
        ::hpke::aead::ChaCha20Poly1305,
        ::hpke::kdf::HkdfSha256,
        KemImpl,
    >(
        &OpModeR::Base,
        &private,
        &encapsulated,
        &vector["info"],
        &vector["ct"],
        &vector["aad"],
    )
    .unwrap();
    assert_eq!(opened, vector["pt"]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn index_envelopes_use_one_primitive_but_cannot_be_opened_as_phase_or_other_domain_material() {
    let mut entropy = TestEntropy(10);
    let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let recipient = recipient(&receiving);
    let index = DomainIndexKey::generate(context().domain, &mut entropy).unwrap();
    let context = EnvelopeContextV1 {
        purpose: SecretPurpose::DomainIndex,
        ..context()
    };
    let envelope = seal_index_envelope(&context, &recipient, &index, &mut entropy).unwrap();
    let opened = open_index_envelope(&context, &recipient, &receiving, &envelope).unwrap();
    assert_eq!(opened.domain(), index.domain());
    assert!(opened.verify_commitment(index.commitment()));
    assert!(matches!(
        open_key_envelope(&context, &recipient, &receiving, &envelope),
        Err(CryptoError::EnvelopeMismatch)
    ));
    for mode in 0..5 {
        let mut changed = context.clone();
        match mode {
            0 => changed.domain = AccessDomainId::from_bytes([0; 32]),
            1 => changed.profile = ProtocolProfileId::from_bytes([0; 32]),
            2 => changed.phase -= 1,
            3 => changed.plan = KeyContextId::from_bytes([0; 32]),
            _ => changed.purpose = SecretPurpose::DomainPhase,
        }
        assert!(open_index_envelope(&changed, &recipient, &receiving, &envelope).is_err());
    }
    let phase = PhaseSecret::from_bytes(*index.expose_secret());
    assert_eq!(
        seal_key_envelope(&context, &recipient, &phase, &mut FailingEntropy(1)),
        Err(CryptoError::EnvelopeMismatch)
    );
    let foreign =
        DomainIndexKey::from_bytes(AccessDomainId::from_bytes([9; 32]), *index.expose_secret());
    assert_eq!(
        seal_index_envelope(&context, &recipient, &foreign, &mut FailingEntropy(1)),
        Err(CryptoError::EnvelopeMismatch)
    );
    assert_eq!(
        seal_index_envelope(&context, &recipient, &index, &mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    );
    for byte in 0..80 {
        let mut bad = envelope.clone();
        if byte < 32 {
            bad.encapsulated_key[byte] ^= 1;
        } else {
            bad.ciphertext[byte - 32] ^= 1;
        }
        assert!(open_index_envelope(&context, &recipient, &receiving, &bad).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn history_envelope_matches_independent_rfc9180_and_cannot_cross_phase_or_index_purposes() {
    // Hand CBOR, noble BLAKE3, RFC 9180 HKDF and libsodium DH/AEAD, independent
    // of the production encoder and HPKE library. Ephemeral IKM is 0x45 * 32.
    let context = EnvelopeContextV1::from_canonical_bytes(
        &hex::decode(include_str!("../vectors/history_context.v1.hex").trim()).unwrap(),
    )
    .unwrap();
    let envelope = KeyEnvelopeV1::from_canonical_bytes(
        &hex::decode(include_str!("../vectors/history_key_envelope.v1.hex").trim()).unwrap(),
    )
    .unwrap();
    let receiving = HpkeReceivingKey::generate(&mut TestEntropy(10)).unwrap();
    let expected = recipient(&receiving);
    assert_eq!(context.purpose, SecretPurpose::DomainHistory);
    assert_eq!(
        context.plan.as_bytes(),
        &hex::decode("69842d13cdf9662402691407f0469bf729129e8c5a6cdad0293befc2b7a271df").unwrap()[..]
    );
    let secret = open_history_key_envelope(&context, &expected, &receiving, &envelope).unwrap();
    assert_eq!(secret.expose_secret(), &[11; 32]);
    assert!(matches!(
        open_key_envelope(&context, &expected, &receiving, &envelope),
        Err(CryptoError::EnvelopeMismatch)
    ));
    assert!(matches!(
        open_index_envelope(&context, &expected, &receiving, &envelope),
        Err(CryptoError::EnvelopeMismatch)
    ));
    for purpose in [SecretPurpose::DomainPhase, SecretPurpose::DomainIndex] {
        let changed = EnvelopeContextV1 {
            purpose,
            ..context.clone()
        };
        assert!(open_history_key_envelope(&changed, &expected, &receiving, &envelope).is_err());
        assert_eq!(
            seal_history_key_envelope(&changed, &expected, &secret, &mut FailingEntropy(1)),
            Err(CryptoError::EnvelopeMismatch)
        );
        if purpose == SecretPurpose::DomainPhase {
            assert!(open_key_envelope(&changed, &expected, &receiving, &envelope).is_err());
        } else {
            assert!(open_index_envelope(&changed, &expected, &receiving, &envelope).is_err());
        }
    }
    for field in 0..4 {
        let mut changed = context.clone();
        match field {
            0 => changed.domain = AccessDomainId::from_bytes([0; 32]),
            1 => changed.profile = ProtocolProfileId::from_bytes([0; 32]),
            2 => changed.phase -= 1,
            _ => changed.plan = KeyContextId::from_bytes([0; 32]),
        }
        assert!(open_history_key_envelope(&changed, &expected, &receiving, &envelope).is_err());
    }
    assert_eq!(
        seal_history_key_envelope(&context, &expected, &secret, &mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    );
    let sealed =
        seal_history_key_envelope(&context, &expected, &secret, &mut TestEntropy(20)).unwrap();
    assert!(
        open_history_key_envelope(&context, &expected, &receiving, &sealed)
            .unwrap()
            .same_secret(&secret)
    );
}
