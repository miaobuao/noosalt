use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_signatures_do_not_authorize_daily_control() {
    use resource_crypto::{SigningDomain, verify_ed25519_signature};
    let phrase =
        RecoveryPhrase::import(&[["abandon"; 23].join(" "), "art".into()].join(" "), "").unwrap();
    for purpose in [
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
}

fn phrase(word: &str, last: &str) -> String {
    [[word; 23].join(" "), last.to_owned()].join(" ")
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_bip39_hkdf_and_ed25519_vectors() {
    // PBKDF2 and HKDF values independently checked with hashlib/HMAC;
    // public keys independently checked with OpenSSL's Ed25519 implementation.
    for (word, last, seed, root, wrap, user) in [
        (
            "abandon",
            "art",
            "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840",
            "ab60bb84f8ba5ea6c46989f813cf4ccb765edb25cf0d3374c5d4a81bc994419d",
            "69f16b568c235fef16e1ffe35b26f9812497d66d06753380dafad01199c45ac1",
            "e420973cac3f0adb528ba3aeac6f1bcbcc0de56ee1a711b8195354d125dcd800",
        ),
        (
            "zoo",
            "vote",
            "e28a37058c7f5112ec9e16a3437cf363a2572d70b6ceb3b6965447623d620f14d06bb321a26b33ec15fcd84a3b5ddfd5520e230c924c87aaa0d559749e044fef",
            "b4e84851314d71596a30e9a99cd0b6ae468c8e8c68d27dce4732be1cb130906e",
            "2115277aece4e05cf1dbee99a17568b978bd365121dc4e94e9c1501b9b58b8dc",
            "52ff3f8026470dde782a135375ec162a271fa65f33909fa3f749d4d16aeae4ed",
        ),
    ] {
        let recovery = RecoveryPhrase::import(&phrase(word, last), "").unwrap();
        assert_eq!(hex::encode(recovery.mnemonic.to_seed_normalized("")), seed);
        let root_seed = recovery.derive_key(USER_ROOT_INFO);
        assert_eq!(hex::encode(*root_seed), root);
        let wrapping_key = recovery.derive_key(b"recovery-bundle-wrap");
        assert_eq!(hex::encode(*wrapping_key), wrap);
        assert_ne!(*root_seed, *wrapping_key);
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
    assert_eq!(normalized.expose_words().as_str(), words);
    let whitespace = format!("\n {} \t", words.replace(' ', "  \n"));
    assert_eq!(
        RecoveryPhrase::import(&whitespace, "").unwrap().user_id(),
        normal.user_id()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn generated_phrase_is_256_bit_english_entropy_and_round_trips() {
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
    let imported = RecoveryPhrase::import(exposed.as_str(), "").unwrap();
    assert_eq!(imported.user_id(), generated.user_id());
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
