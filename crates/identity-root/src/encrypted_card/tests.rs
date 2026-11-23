use super::*;
use crate::EntropyUnavailable;
use protocol_types::OperationId;

struct CounterEntropy(u8);

impl EntropySource for CounterEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        self.0 = self.0.wrapping_add(1);
        Ok(())
    }
}

fn fast_params() -> Argon2idParams {
    Argon2idParams {
        m_kib: Argon2idParams::MIN_M_KIB,
        t_cost: Argon2idParams::MIN_T_COST,
        p_cost: Argon2idParams::MIN_P_COST,
    }
}

fn sample_card(seed: u8) -> RecoveryCard {
    let mut entropy = CounterEntropy(seed);
    RecoveryCard::generate(
        OperationId::from_bytes([seed; 32]),
        IdentityProfileId::from_bytes([seed.wrapping_add(1); 32]),
        &mut entropy,
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn encrypted_card_default_roundtrip_cbor_and_armor() {
    let mut entropy = CounterEntropy(0x10);
    let card = sample_card(0x20);
    let encrypted = EncryptedRecoveryCard::seal(
        &card,
        "correct horse battery",
        Some("  favorite noodle place  "),
        &mut entropy,
    )
    .unwrap();

    let preview = encrypted.preview();
    assert_eq!(preview.card_type, PASSWORD_CARD_TYPE);
    assert_eq!(preview.user, card.binding().user);
    assert_eq!(preview.profile, card.binding().profile);
    assert_eq!(preview.hint.as_deref(), Some("favorite noodle place"));

    let raw = encrypted.to_bytes();
    let from_raw = EncryptedRecoveryCard::from_bytes_or_armor(&raw).unwrap();
    assert_eq!(from_raw.preview(), preview);

    let armor = encrypted.to_armor();
    assert!(armor.starts_with(ENCRYPTED_CARD_ARMOR_PREFIX));
    let wrapped_armor = format!(
        "  {}\n{}\t ",
        &armor[..armor.len() / 2],
        &armor[armor.len() / 2..]
    );
    let from_armor = EncryptedRecoveryCard::from_bytes_or_armor(wrapped_armor.as_bytes()).unwrap();
    assert_eq!(from_armor.preview(), preview);

    let opened = from_armor.open("correct horse battery").unwrap();
    assert_eq!(opened.operation(), card.operation());
    assert_eq!(opened.binding(), card.binding());
    assert_eq!(
        opened.phrase().expose_words().as_str(),
        card.phrase().expose_words().as_str()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn encrypted_card_nfkc_and_blank_hint_handling() {
    let mut entropy = CounterEntropy(0x30);
    let card = sample_card(0x40);
    let encrypted = EncryptedRecoveryCard::seal_with_params(
        &card,
        "ｐａｓｓｗｏｒｄ１２３",
        Some("   \t\n  "),
        fast_params(),
        &mut entropy,
    )
    .unwrap();
    assert_eq!(encrypted.hint(), None);
    let opened = encrypted.open("password123").unwrap();
    assert_eq!(opened.binding(), card.binding());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn encrypted_card_rejects_weak_password_long_hint_and_wrong_password() {
    let mut entropy = CounterEntropy(0x50);
    let card = sample_card(0x60);

    assert_eq!(
        EncryptedRecoveryCard::seal_with_params(&card, "short7", None, fast_params(), &mut entropy)
            .err(),
        Some(IdentityError::WeakRecoveryPassword)
    );
    assert_eq!(
        EncryptedRecoveryCard::seal_with_params(
            &card,
            "        ",
            None,
            fast_params(),
            &mut entropy
        )
        .err(),
        Some(IdentityError::WeakRecoveryPassword)
    );
    let long_hint = "a".repeat(MAX_RECOVERY_HINT_BYTES + 1);
    assert_eq!(
        EncryptedRecoveryCard::seal_with_params(
            &card,
            "validpassword",
            Some(&long_hint),
            fast_params(),
            &mut entropy
        )
        .err(),
        Some(IdentityError::HintTooLong)
    );

    let encrypted = EncryptedRecoveryCard::seal_with_params(
        &card,
        "validpassword",
        Some("hint"),
        fast_params(),
        &mut entropy,
    )
    .unwrap();
    assert_eq!(
        encrypted.open("wrongpassword").err(),
        Some(IdentityError::WrongRecoveryPassword)
    );
    assert_eq!(
        encrypted.open("").err(),
        Some(IdentityError::WrongRecoveryPassword)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn encrypted_card_rejects_unknown_type_and_param_tampering_and_aad_mutations() {
    let mut entropy = CounterEntropy(0x70);
    let card = sample_card(0x80);
    let encrypted = EncryptedRecoveryCard::seal_with_params(
        &card,
        "validpassword",
        Some("my hint"),
        fast_params(),
        &mut entropy,
    )
    .unwrap();

    let mut unknown_type = Encoder::default();
    unknown_type.array(9);
    encode_header(
        &mut unknown_type,
        "future-passkey-prf-v1",
        encrypted.user,
        encrypted.profile,
        encrypted.hint.as_deref(),
        &encrypted.salt,
        encrypted.params,
        &encrypted.nonce,
    );
    unknown_type.bytes(&encrypted.ciphertext);
    assert_eq!(
        EncryptedRecoveryCard::from_bytes(&unknown_type.into_bytes()).err(),
        Some(IdentityError::UnsupportedRecoveryCardType)
    );

    let mut empty_type = Encoder::default();
    empty_type.array(9);
    encode_header(
        &mut empty_type,
        "",
        encrypted.user,
        encrypted.profile,
        encrypted.hint.as_deref(),
        &encrypted.salt,
        encrypted.params,
        &encrypted.nonce,
    );
    empty_type.bytes(&encrypted.ciphertext);
    assert_eq!(
        EncryptedRecoveryCard::from_bytes(&empty_type.into_bytes()).err(),
        Some(IdentityError::InvalidRecoveryCard)
    );

    // Parameter downgrade and OOM DoS bounds must fail at decode time.
    for bad_params in [
        Argon2idParams {
            m_kib: Argon2idParams::MIN_M_KIB - 1,
            t_cost: 2,
            p_cost: 1,
        },
        Argon2idParams {
            m_kib: Argon2idParams::MAX_M_KIB + 1,
            t_cost: 2,
            p_cost: 1,
        },
        Argon2idParams {
            m_kib: Argon2idParams::MIN_M_KIB,
            t_cost: 1,
            p_cost: 1,
        },
        Argon2idParams {
            m_kib: Argon2idParams::MIN_M_KIB,
            t_cost: Argon2idParams::MAX_T_COST + 1,
            p_cost: 1,
        },
        Argon2idParams {
            m_kib: Argon2idParams::MIN_M_KIB,
            t_cost: 2,
            p_cost: 0,
        },
        Argon2idParams {
            m_kib: Argon2idParams::MIN_M_KIB,
            t_cost: 2,
            p_cost: Argon2idParams::MAX_P_COST + 1,
        },
    ] {
        let mut tampered = encrypted.clone();
        tampered.params = bad_params;
        assert_eq!(
            EncryptedRecoveryCard::from_bytes(&tampered.to_bytes()).err(),
            Some(IdentityError::InvalidRecoveryCard)
        );
    }

    // Mutating any AAD-covered field or ciphertext must fail authentication.
    let mut bad_hint = encrypted.clone();
    bad_hint.hint = Some("tampered hint".to_owned());
    assert!(
        EncryptedRecoveryCard::from_bytes(&bad_hint.to_bytes())
            .unwrap()
            .open("validpassword")
            .is_err()
    );

    let mut bad_user = encrypted.clone();
    bad_user.user = UserId::from_bytes([0xff; 32]);
    assert!(
        EncryptedRecoveryCard::from_bytes(&bad_user.to_bytes())
            .unwrap()
            .open("validpassword")
            .is_err()
    );

    let mut bad_profile = encrypted.clone();
    bad_profile.profile = IdentityProfileId::from_bytes([0xee; 32]);
    assert!(
        EncryptedRecoveryCard::from_bytes(&bad_profile.to_bytes())
            .unwrap()
            .open("validpassword")
            .is_err()
    );

    let mut bad_salt = encrypted.clone();
    bad_salt.salt[0] ^= 0xff;
    assert!(
        EncryptedRecoveryCard::from_bytes(&bad_salt.to_bytes())
            .unwrap()
            .open("validpassword")
            .is_err()
    );

    let mut bad_nonce = encrypted.clone();
    bad_nonce.nonce[0] ^= 0xff;
    assert!(
        EncryptedRecoveryCard::from_bytes(&bad_nonce.to_bytes())
            .unwrap()
            .open("validpassword")
            .is_err()
    );

    let mut bad_ct = encrypted.clone();
    bad_ct.ciphertext[0] ^= 0xff;
    assert!(
        EncryptedRecoveryCard::from_bytes(&bad_ct.to_bytes())
            .unwrap()
            .open("validpassword")
            .is_err()
    );

    // Truncated / trailing bytes fail cleanly.
    let raw = encrypted.to_bytes();
    for end in [0, 1, 10, raw.len() - 1] {
        assert_eq!(
            EncryptedRecoveryCard::from_bytes(&raw[..end]).err(),
            Some(IdentityError::InvalidRecoveryCard)
        );
    }
    let mut with_trailing = raw;
    with_trailing.push(0);
    assert_eq!(
        EncryptedRecoveryCard::from_bytes(&with_trailing).err(),
        Some(IdentityError::InvalidRecoveryCard)
    );
}

#[cfg(not(target_arch = "wasm32"))]
mod proptest_recovery_adversarial {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(96))]

        #[test]
        fn proptest_encrypted_recovery_card_decode_never_panics_and_enforces_canonical_bijection(
            raw in proptest::collection::vec(any::<u8>(), 0..1024),
            armor in "[a-zA-Z0-9:_-]{0,256}",
        ) {
            if let Ok(card) = EncryptedRecoveryCard::from_bytes(&raw) {
                let reencoded = card.to_bytes();
                prop_assert_eq!(reencoded.as_slice(), raw.as_slice());
                let armored = card.to_armor();
                let roundtrip = EncryptedRecoveryCard::from_bytes_or_armor(armored.as_bytes())
                    .expect("armor roundtrip must succeed");
                prop_assert_eq!(roundtrip.to_bytes(), raw);
            }
            let _ = EncryptedRecoveryCard::from_bytes_or_armor(armor.as_bytes());
        }

        #[test]
        fn proptest_argon2_params_outside_security_bounds_are_always_rejected(
            m_kib in any::<u32>(),
            t_cost in any::<u32>(),
            p_cost in any::<u32>(),
        ) {
            let valid = (Argon2idParams::MIN_M_KIB..=Argon2idParams::MAX_M_KIB).contains(&m_kib)
                && (Argon2idParams::MIN_T_COST..=Argon2idParams::MAX_T_COST).contains(&t_cost)
                && (Argon2idParams::MIN_P_COST..=Argon2idParams::MAX_P_COST).contains(&p_cost)
                && m_kib >= p_cost.saturating_mul(8);
            let params = Argon2idParams { m_kib, t_cost, p_cost };
            prop_assert_eq!(params.validate().is_ok(), valid);
        }
    }
}
