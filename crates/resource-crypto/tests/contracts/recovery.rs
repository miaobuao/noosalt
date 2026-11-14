use resource_crypto::*;
use resource_types::codec::{DecodeError, WireValue};
use resource_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeV1, SecretPurpose,
};
use resource_types::recovery::{
    RecoveryEnvelopeContextV1, RecoveryKeyEnvelopeV1, RecoveryPublicKey,
};
use resource_types::*;

use super::support::{FailingEntropy, TestEntropy};

fn context() -> RecoveryEnvelopeContextV1 {
    RecoveryEnvelopeContextV1 {
        user: UserId::from_bytes([1; 32]),
        backup: BackupId::from_bytes([2; 32]),
        profile: ProtocolProfileId::from_bytes([3; 32]),
    }
}

fn strict_encoding<T: WireValue + Eq + std::fmt::Debug>(value: &T, bytes: &[u8]) {
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(&T::from_canonical_bytes(bytes).unwrap(), value);
    for end in 0..bytes.len() {
        assert!(T::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert_eq!(
        T::from_canonical_bytes(&extra),
        Err(DecodeError::TrailingData)
    );
    for prefix in [vec![bytes[0], 2], vec![bytes[0], 0x18, 1]] {
        let mut wrong = prefix;
        wrong.extend_from_slice(&bytes[2..]);
        assert!(T::from_canonical_bytes(&wrong).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independently_derived_recovery_envelope_and_context_are_strict_schema_one_values() {
    // Independent CBOR, HMAC/HKDF, libsodium X25519 and AEAD; the generator
    // first checks its HPKE schedule against the CFRG base-mode vector.
    let bytes =
        hex::decode(include_str!("../vectors/recovery_key_envelope.v1.hex").trim()).unwrap();
    let envelope = RecoveryKeyEnvelopeV1::from_canonical_bytes(&bytes).unwrap();
    let key = RecoveryReceivingKey::derive(&[0x44; 32]);
    assert_eq!(
        hex::encode(key.public_key().as_bytes()),
        "86e76b8dd088dabf46d94d4820a251861376de69c3a36f2e53f8bffcdb519e00"
    );
    let opened = open_recovery_key_envelope(&context(), key.public_key(), &key, &envelope).unwrap();
    assert_eq!(opened.expose_secret(), &[0x46; 32]);
    strict_encoding(&envelope, &bytes);
    let bytes = hex::decode(include_str!("../vectors/recovery_context.v1.hex").trim()).unwrap();
    strict_encoding(&context(), &bytes);
    for offset in [2, bytes.len() - 1] {
        let mut wrong = bytes.clone();
        wrong[offset] ^= 1;
        assert!(RecoveryEnvelopeContextV1::from_canonical_bytes(&wrong).is_err());
    }
    assert!(SecretPurpose::from_canonical_bytes(&[1]).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn public_only_sealing_binds_user_backup_profile_recipient_and_every_ciphertext_byte() {
    let key = RecoveryReceivingKey::derive(&[0x44; 32]);
    let public = key.public_key();
    drop(key);
    let secret = RecoveryBundleKey::generate(&mut TestEntropy(0x46)).unwrap();
    let envelope =
        seal_recovery_key_envelope(&context(), public, &secret, &mut TestEntropy(0x47)).unwrap();
    let key = RecoveryReceivingKey::derive(&[0x44; 32]);
    assert_eq!(
        open_recovery_key_envelope(&context(), public, &key, &envelope)
            .unwrap()
            .expose_secret(),
        secret.expose_secret()
    );
    let different =
        seal_recovery_key_envelope(&context(), public, &secret, &mut TestEntropy(0x48)).unwrap();
    assert_ne!(envelope.encapsulated_key, different.encapsulated_key);
    assert_ne!(envelope.ciphertext, different.ciphertext);
    for field in 0..3 {
        let mut changed = context();
        match field {
            0 => changed.user = UserId::from_bytes([0; 32]),
            1 => changed.backup = BackupId::from_bytes([0; 32]),
            _ => changed.profile = ProtocolProfileId::from_bytes([0; 32]),
        }
        assert!(matches!(
            open_recovery_key_envelope(&changed, public, &key, &envelope),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
    let other = RecoveryReceivingKey::derive(&[0x49; 32]);
    for (expected, key) in [(public, &other), (other.public_key(), &other)] {
        assert!(matches!(
            open_recovery_key_envelope(&context(), expected, key, &envelope),
            Err(CryptoError::EnvelopeMismatch)
        ));
    }
    for byte in 0..112 {
        let mut wrong = envelope.clone();
        match byte {
            0..32 => {
                let mut public = *public.as_bytes();
                public[byte] ^= 1;
                wrong.recipient = RecoveryPublicKey::from_bytes(public);
            }
            32..64 => wrong.encapsulated_key[byte - 32] ^= 1,
            _ => wrong.ciphertext[byte - 64] ^= 1,
        }
        assert!(open_recovery_key_envelope(&context(), public, &key, &wrong).is_err());
    }
    let mut zero = envelope;
    zero.encapsulated_key.fill(0);
    assert!(matches!(
        open_recovery_key_envelope(&context(), public, &key, &zero),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_and_device_envelopes_cannot_be_transplanted_even_with_the_same_kem_key() {
    let recovery = RecoveryReceivingKey::derive(&[0x44; 32]);
    let device = HpkeReceivingKey::generate(&mut TestEntropy(0x44)).unwrap();
    assert_eq!(recovery.public_key().as_bytes(), &device.public_key());
    let secret = RecoveryBundleKey::from_bytes([0x46; 32]);
    let envelope = seal_recovery_key_envelope(
        &context(),
        recovery.public_key(),
        &secret,
        &mut TestEntropy(0x47),
    )
    .unwrap();
    let recipient = EnvelopeRecipientV1 {
        user: context().user,
        device: DeviceId::from_bytes([4; 32]),
        key_id: ReceivingKeyId::from_bytes([5; 32]),
        public_key: device.public_key(),
    };
    let domain = EnvelopeContextV1 {
        profile: context().profile,
        domain: AccessDomainId::from_bytes([2; 32]),
        phase: 0,
        plan: KeyContextId::from_bytes([3; 32]),
        purpose: SecretPurpose::DomainPhase,
    };
    let transplanted = KeyEnvelopeV1 {
        recipient: recipient.clone(),
        encapsulated_key: envelope.encapsulated_key,
        ciphertext: envelope.ciphertext,
    };
    assert!(matches!(
        open_key_envelope(&domain, &recipient, &device, &transplanted),
        Err(CryptoError::AuthenticationFailed)
    ));
    let daily = seal_key_envelope(
        &domain,
        &recipient,
        &PhaseSecret::from_bytes(*secret.expose_secret()),
        &mut TestEntropy(0x47),
    )
    .unwrap();
    let transplanted = RecoveryKeyEnvelopeV1 {
        recipient: recovery.public_key(),
        encapsulated_key: daily.encapsulated_key,
        ciphertext: daily.ciphertext,
    };
    assert!(matches!(
        open_recovery_key_envelope(&context(), recovery.public_key(), &recovery, &transplanted),
        Err(CryptoError::AuthenticationFailed)
    ));
    for public in [[0; 32], {
        let mut one = [0; 32];
        one[0] = 1;
        one
    }] {
        assert_eq!(
            seal_recovery_key_envelope(
                &context(),
                RecoveryPublicKey::from_bytes(public),
                &secret,
                &mut TestEntropy(0x47)
            ),
            Err(CryptoError::InvalidReceivingKey)
        );
    }
    assert!(matches!(
        RecoveryBundleKey::generate(&mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    ));
    assert_eq!(
        seal_recovery_key_envelope(
            &context(),
            recovery.public_key(),
            &secret,
            &mut FailingEntropy(1)
        ),
        Err(CryptoError::EntropyUnavailable)
    );
}
