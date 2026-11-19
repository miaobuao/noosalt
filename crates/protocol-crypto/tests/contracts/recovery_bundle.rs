use protocol_crypto::*;
use protocol_types::cipher::{CipherObjectV1, ObjectNonce};
use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::local::EncryptedLocalRecordV1;
use protocol_types::recovery::{EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1};
use protocol_types::{BackupId, ObjectId, ProtocolProfileId, UserId};

use super::support::{FailingEntropy, TestEntropy};

fn context() -> RecoveryEnvelopeContextV1 {
    RecoveryEnvelopeContextV1 {
        user: UserId::from_bytes([1; 32]),
        backup: BackupId::from_bytes([2; 32]),
        profile: ProtocolProfileId::from_bytes([3; 32]),
    }
}

const PAYLOAD: &[u8] = b"recovery closure payload\0\xff";

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn independent_bundle_vector_binds_the_original_hpke_envelope_and_strict_wire_shape() {
    // Hand-encoded CBOR and libsodium AEAD, using the independently verified
    // existing HPKE envelope wrapping DEK 0x46, and payload nonce 0x48.
    let bytes = hex::decode(include_str!("../vectors/recovery_bundle.v1.hex").trim()).unwrap();
    let key = RecoveryReceivingKey::derive(&[0x44; 32]);
    let public = key.public_key();
    let bundle = EncryptedRecoveryBundleV1::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(bundle.to_canonical_bytes(), bytes);
    assert_eq!(
        EncryptedRecoveryBundleV1::from_canonical_bytes(&bytes).unwrap(),
        bundle
    );
    assert_eq!(bundle.id(), ObjectId::for_stored_object(&bytes));
    assert_eq!(
        open_recovery_bundle(&context(), public, &key, &bundle)
            .unwrap()
            .as_bytes(),
        PAYLOAD
    );
    for end in 0..bytes.len() {
        assert!(EncryptedRecoveryBundleV1::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert_eq!(
        EncryptedRecoveryBundleV1::from_canonical_bytes(&extra),
        Err(DecodeError::TrailingData)
    );
    for prefix in [vec![bytes[0], 2], vec![bytes[0], 0x18, 1]] {
        let mut wrong = prefix;
        wrong.extend_from_slice(&bytes[2..]);
        assert!(EncryptedRecoveryBundleV1::from_canonical_bytes(&wrong).is_err());
    }
    let mut wrong = bytes.clone();
    wrong[4] ^= 1; // Purpose label.
    assert!(EncryptedRecoveryBundleV1::from_canonical_bytes(&wrong).is_err());
    assert!(CipherObjectV1::from_canonical_bytes(&bytes).is_err());
    assert!(EncryptedLocalRecordV1::from_canonical_bytes(&bytes).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bundle_opening_rejects_context_recipient_nonce_envelope_and_payload_substitution() {
    let key = RecoveryReceivingKey::derive(&[0x44; 32]);
    let public = key.public_key();
    let bundle = seal_recovery_bundle(&context(), public, PAYLOAD, &mut TestEntropy(0x46)).unwrap();
    let other = RecoveryReceivingKey::derive(&[0x45; 32]);
    for (recipient, receiving) in [(other.public_key(), &key), (public, &other)] {
        assert!(matches!(
            open_recovery_bundle(&context(), recipient, receiving, &bundle),
            Err(CryptoError::EnvelopeMismatch)
        ));
    }
    for field in 0..3 {
        let mut changed = context();
        match field {
            0 => changed.user = UserId::from_bytes([9; 32]),
            1 => changed.backup = BackupId::from_bytes([9; 32]),
            _ => changed.profile = ProtocolProfileId::from_bytes([9; 32]),
        }
        assert!(matches!(
            open_recovery_bundle(&changed, public, &key, &bundle),
            Err(CryptoError::EnvelopeMismatch)
        ));
        let mut wrong = bundle.clone();
        wrong.context = changed.clone();
        assert!(open_recovery_bundle(&changed, public, &key, &wrong).is_err());
    }
    for position in 0..24 {
        let mut wrong = bundle.clone();
        let mut nonce = *wrong.nonce.as_bytes();
        nonce[position] ^= 1;
        wrong.nonce = ObjectNonce::from_bytes(nonce);
        assert!(open_recovery_bundle(&context(), public, &key, &wrong).is_err());
    }
    for position in 0..32 + 32 + 48 + bundle.ciphertext.len() {
        let mut wrong = bundle.clone();
        match position {
            0..32 => {
                let mut recipient = *wrong.envelope.recipient.as_bytes();
                recipient[position] ^= 1;
                wrong.envelope.recipient =
                    protocol_types::recovery::RecoveryPublicKey::from_bytes(recipient);
            }
            32..64 => wrong.envelope.encapsulated_key[position - 32] ^= 1,
            64..112 => wrong.envelope.ciphertext[position - 64] ^= 1,
            _ => wrong.ciphertext[position - 112] ^= 1,
        }
        assert_ne!(wrong.id(), bundle.id());
        assert!(open_recovery_bundle(&context(), public, &key, &wrong).is_err());
    }
    // A second valid envelope for the SAME key must not authenticate the
    // original payload: the entire wrapping transcript is bound as AAD.
    let mut wrong = bundle.clone();
    wrong.envelope = seal_recovery_key_envelope(
        &context(),
        public,
        &RecoveryBundleKey::from_bytes([0x46; 32]),
        &mut TestEntropy(0x49),
    )
    .unwrap();
    assert!(matches!(
        open_recovery_bundle(&context(), public, &key, &wrong),
        Err(CryptoError::AuthenticationFailed)
    ));
    for end in 0..bundle.ciphertext.len() {
        let mut wrong = bundle.clone();
        wrong.ciphertext.truncate(end);
        assert!(open_recovery_bundle(&context(), public, &key, &wrong).is_err());
        if end < 16 {
            assert!(
                EncryptedRecoveryBundleV1::from_canonical_bytes(&wrong.to_canonical_bytes())
                    .is_err()
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn public_only_bundle_refresh_uses_fresh_keys_and_nonces_without_root_material() {
    let public = RecoveryReceivingKey::derive(&[0x44; 32]).public_key();
    let mut entropy = TestEntropy(0x46);
    for plaintext in [&[][..], PAYLOAD, &[0x95; 1024][..]] {
        let first = seal_recovery_bundle(&context(), public, plaintext, &mut entropy).unwrap();
        let second = seal_recovery_bundle(&context(), public, plaintext, &mut entropy).unwrap();
        assert_ne!(first.envelope, second.envelope);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
        let key = RecoveryReceivingKey::derive(&[0x44; 32]);
        for bundle in [first, second] {
            assert_eq!(
                open_recovery_bundle(&context(), public, &key, &bundle)
                    .unwrap()
                    .as_bytes(),
                plaintext
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_bundle_entropy_failure_returns_no_partial_ciphertext() {
    let public = RecoveryReceivingKey::derive(&[0x44; 32]).public_key();
    for fail_at in 1..=3 {
        assert!(matches!(
            seal_recovery_bundle(&context(), public, PAYLOAD, &mut FailingEntropy(fail_at)),
            Err(CryptoError::EntropyUnavailable)
        ));
    }
}
