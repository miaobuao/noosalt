use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_signatures_do_not_authorize_daily_control() {
    use resource_crypto::{SigningDomain, verify_ed25519_signature};
    let phrase =
        RecoveryPhrase::import(&[["abandon"; 23].join(" "), "art".into()].join(" "), "").unwrap();
    for purpose in [
        RecoverySigningPurpose::SessionAuthentication,
        RecoverySigningPurpose::InitializeUser,
        RecoverySigningPurpose::RecoverUser,
        RecoverySigningPurpose::RecoverDomain,
    ] {
        let signature = phrase.sign_recovery(purpose, b"ceremony").unwrap();
        verify_ed25519_signature(
            phrase.user_id().as_bytes(),
            purpose.domain(),
            b"ceremony",
            &signature,
        )
        .unwrap();
        for wrong in [
            SigningDomain::LocalAuthentication,
            SigningDomain::SessionAuthentication,
            SigningDomain::UserControl,
            SigningDomain::DomainControl,
            SigningDomain::ContentFact,
        ] {
            assert!(
                verify_ed25519_signature(
                    phrase.user_id().as_bytes(),
                    wrong,
                    b"ceremony",
                    &signature,
                )
                .is_err()
            );
        }
    }
    let signature = phrase
        .sign_recovery(RecoverySigningPurpose::SessionAuthentication, b"ceremony")
        .unwrap();
    for wrong in [
        SigningDomain::UserInitialization,
        SigningDomain::UserRecovery,
        SigningDomain::DomainRecovery,
    ] {
        assert!(
            verify_ed25519_signature(phrase.user_id().as_bytes(), wrong, b"ceremony", &signature,)
                .is_err()
        );
    }
}

fn phrase(word: &str, last: &str) -> String {
    [[word; 23].join(" "), last.to_owned()].join(" ")
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_bip39_hkdf_ed25519_and_recovery_hpke_vectors() {
    // PBKDF2 and HKDF values independently checked with hashlib/HMAC;
    // Ed25519 with OpenSSL, RFC 9180 DeriveKeyPair with HMAC and libsodium.
    for (word, last, seed, root, recovery_ikm, recovery_public, user) in [
        (
            "abandon",
            "art",
            "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840",
            "ab60bb84f8ba5ea6c46989f813cf4ccb765edb25cf0d3374c5d4a81bc994419d",
            "f3b84a13cac31908b370417ee8c539637db6f0476a73d6cacf81f2cc073205c5",
            "a742bb864cf29ac62db4ea8a0dfa9a79d0588bb015485b9d64a695e7a8e94016",
            "e420973cac3f0adb528ba3aeac6f1bcbcc0de56ee1a711b8195354d125dcd800",
        ),
        (
            "zoo",
            "vote",
            "e28a37058c7f5112ec9e16a3437cf363a2572d70b6ceb3b6965447623d620f14d06bb321a26b33ec15fcd84a3b5ddfd5520e230c924c87aaa0d559749e044fef",
            "b4e84851314d71596a30e9a99cd0b6ae468c8e8c68d27dce4732be1cb130906e",
            "cb3538c0b1d39c0080a31c7f44392c9d23afd9084e013b2e117af140685b4c1b",
            "696506cf63c8847a31eb4a1025ce9a2496415ac0488b61bfeddb6ce18c96ad09",
            "52ff3f8026470dde782a135375ec162a271fa65f33909fa3f749d4d16aeae4ed",
        ),
    ] {
        let recovery = RecoveryPhrase::import(&phrase(word, last), "").unwrap();
        assert_eq!(hex::encode(recovery.mnemonic.to_seed_normalized("")), seed);
        let root_seed = recovery.derive_key(USER_ROOT_INFO);
        assert_eq!(hex::encode(*root_seed), root);
        let hpke_ikm = recovery.derive_key(RECOVERY_HPKE_INFO);
        assert_eq!(hex::encode(*hpke_ikm), recovery_ikm);
        assert_ne!(*root_seed, *hpke_ikm);
        let public = recovery.recovery_public_key();
        assert_eq!(hex::encode(public.as_bytes()), recovery_public);
        assert_eq!(recovery.recovery_receiving_key().public_key(), public);
        assert_ne!(public.as_bytes(), recovery.user_id().as_bytes());
        assert_eq!(hex::encode(recovery.user_id().as_bytes()), user);
        assert_eq!(recovery.verify_user(recovery.user_id()), Ok(()));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn import_rejects_invalid_counts_checksum_language_and_passphrase() {
    for count in [0, 12, 15, 18, 21, 25] {
        assert!(matches!(
            RecoveryPhrase::import(&vec!["abandon"; count].join(" "), ""),
            Err(IdentityError::InvalidWordCount)
        ));
    }
    for words in [
        phrase("abandon", "abandon"),
        phrase("notaword", "art"),
        phrase("abandon", "ART"),
    ] {
        assert!(matches!(
            RecoveryPhrase::import(&words, ""),
            Err(IdentityError::InvalidMnemonic)
        ));
    }
    for passphrase in ["TREZOR", " ", "\u{200b}"] {
        assert!(matches!(
            RecoveryPhrase::import(&phrase("abandon", "art"), passphrase),
            Err(IdentityError::UnsupportedPassphrase)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn valid_phrase_for_another_user_is_not_recovery() {
    let first = RecoveryPhrase::import(&phrase("abandon", "art"), "").unwrap();
    let other = RecoveryPhrase::import(&phrase("zoo", "vote"), "").unwrap();
    assert_eq!(
        first.verify_user(other.user_id()),
        Err(IdentityError::UserMismatch)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn nfkd_normalization_and_whitespace_do_not_change_the_user() {
    let words = phrase("abandon", "art");
    // Full-width ASCII is compatibility-equivalent under NFKD.
    let full_width: String = words
        .chars()
        .map(|character| {
            if character == ' ' {
                '\u{3000}'
            } else {
                char::from_u32(character as u32 + 0xfee0).unwrap()
            }
        })
        .collect();
    let normal = RecoveryPhrase::import(&words, "").unwrap();
    let normalized = RecoveryPhrase::import(&full_width, "").unwrap();
    assert_eq!(normal.user_id(), normalized.user_id());
    assert_eq!(
        normal.recovery_public_key(),
        normalized.recovery_public_key()
    );
    assert_eq!(normalized.expose_words().as_str(), words);
    let whitespace = format!("\n {} \t", words.replace(' ', "  \n"));
    assert_eq!(
        RecoveryPhrase::import(&whitespace, "").unwrap().user_id(),
        normal.user_id()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn generated_256_bit_phrase_recovers_public_only_envelopes_after_the_root_is_dropped() {
    use resource_crypto::{
        RecoveryBundleKey, RecoveryMaterialBinding, RecoveryMaterialCheck,
        open_recovery_key_envelope, seal_recovery_key_envelope,
    };
    use resource_types::recovery::RecoveryEnvelopeContextV1;
    use resource_types::{BackupId, IdentityProfileId, ProtocolProfileId};
    struct TestEntropy;
    impl EntropySource for TestEntropy {
        fn fill_256_bits(
            &mut self,
            output: &mut [u8; 32],
        ) -> Result<(), crate::EntropyUnavailable> {
            *output = [0xff; 32];
            Ok(())
        }
    }
    let generated = RecoveryPhrase::generate(&mut TestEntropy).unwrap();
    let exposed = generated.expose_words();
    assert_eq!(exposed.as_str().split_whitespace().count(), 24);
    assert_eq!(generated.mnemonic.to_entropy().len(), 32);
    assert_eq!(exposed.as_str(), phrase("zoo", "vote"));
    let user = generated.user_id();
    let public = generated.recovery_public_key();
    drop(generated);
    let context = RecoveryEnvelopeContextV1 {
        user,
        backup: BackupId::from_bytes([0x40; 32]),
        profile: ProtocolProfileId::from_bytes([0x41; 32]),
    };
    let secret = RecoveryBundleKey::generate(&mut TestEntropy).unwrap();
    let envelope = seal_recovery_key_envelope(&context, public, &secret, &mut TestEntropy).unwrap();
    let binding = RecoveryMaterialBinding {
        user,
        profile: IdentityProfileId::from_bytes([0x42; 32]),
        public_key: public,
    };
    let check = RecoveryMaterialCheck::new(binding, &mut TestEntropy).unwrap();
    let imported = RecoveryPhrase::import(exposed.as_str(), "").unwrap();
    assert_eq!(imported.verify_user(user), Ok(()));
    assert_eq!(imported.recovery_public_key(), public);
    assert_eq!(
        imported.verify_recovery_material(&check).unwrap().binding(),
        binding
    );
    let opened = open_recovery_key_envelope(
        &context,
        public,
        &imported.recovery_receiving_key(),
        &envelope,
    )
    .unwrap();
    assert_eq!(opened.expose_secret(), secret.expose_secret());
    let wrong = RecoveryPhrase::import(&phrase("abandon", "art"), "").unwrap();
    assert_eq!(wrong.verify_user(user), Err(IdentityError::UserMismatch));
    assert!(matches!(
        wrong.verify_recovery_material(&check),
        Err(IdentityError::UserMismatch)
    ));
    assert!(matches!(
        open_recovery_key_envelope(&context, public, &wrong.recovery_receiving_key(), &envelope),
        Err(CryptoError::EnvelopeMismatch)
    ));
    let incorrect = RecoveryMaterialCheck::new(
        RecoveryMaterialBinding {
            public_key: wrong.recovery_public_key(),
            ..binding
        },
        &mut TestEntropy,
    )
    .unwrap();
    assert!(matches!(
        imported.verify_recovery_material(&incorrect),
        Err(IdentityError::Crypto(CryptoError::EnvelopeMismatch))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn entropy_failure_does_not_generate_recovery_material() {
    struct FailedEntropy;
    impl EntropySource for FailedEntropy {
        fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), crate::EntropyUnavailable> {
            Err(crate::EntropyUnavailable)
        }
    }
    assert!(matches!(
        RecoveryPhrase::generate(&mut FailedEntropy),
        Err(IdentityError::EntropyUnavailable)
    ));
}
