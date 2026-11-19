use super::*;
use crate::EntropyUnavailable;

struct Entropy {
    remaining: usize,
    next: u8,
}
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.remaining == 0 {
            return Err(EntropyUnavailable);
        }
        self.remaining -= 1;
        output.fill(self.next);
        self.next += 1;
        Ok(())
    }
}

fn binding(key: &RecoveryReceivingKey) -> RecoveryMaterialBinding {
    RecoveryMaterialBinding {
        user: UserId::from_bytes([1; 32]),
        profile: IdentityProfileId::from_bytes([2; 32]),
        public_key: key.public_key(),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_setup_checks_bind_the_original_context_and_plaintext_without_issuing_a_capability() {
    let key = RecoveryReceivingKey::derive(&[0x44; 32]);
    let other = RecoveryReceivingKey::derive(&[0x45; 32]);
    let mut entropy = Entropy {
        remaining: 3,
        next: 0x50,
    };
    let check = RecoveryMaterialCheck::new(binding(&key), &mut entropy).unwrap();
    assert_eq!(entropy.remaining, 0);
    assert_eq!(check.verify(&key).unwrap().binding(), binding(&key));
    assert!(matches!(
        check.verify(&other),
        Err(CryptoError::EnvelopeMismatch)
    ));
    assert_eq!(check.verify(&key).unwrap().binding(), binding(&key));
    for field in 0..6 {
        let mut check = RecoveryMaterialCheck::new(
            binding(&key),
            &mut Entropy {
                remaining: 3,
                next: 0x50,
            },
        )
        .unwrap();
        match field {
            0 => check.binding.user = UserId::from_bytes([0; 32]),
            1 => check.binding.profile = IdentityProfileId::from_bytes([0; 32]),
            2 => check.challenge[0] ^= 1,
            3 => check.expected = Zeroizing::new([0; 32]),
            4 => check.ciphertext[47] ^= 1,
            _ => check.encapsulated.fill(0),
        }
        assert!(matches!(
            check.verify(&key),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_setup_never_returns_partial_checks_after_any_entropy_failure_or_a_low_order_key() {
    let key = RecoveryReceivingKey::derive(&[0x44; 32]);
    for remaining in 0..3 {
        assert!(matches!(
            RecoveryMaterialCheck::new(
                binding(&key),
                &mut Entropy {
                    remaining,
                    next: 0x50
                }
            ),
            Err(CryptoError::EntropyUnavailable)
        ));
    }
    let mut invalid = binding(&key);
    invalid.public_key = RecoveryPublicKey::from_bytes([0; 32]);
    assert!(matches!(
        RecoveryMaterialCheck::new(
            invalid,
            &mut Entropy {
                remaining: 3,
                next: 0x50
            }
        ),
        Err(CryptoError::InvalidReceivingKey)
    ));
}
