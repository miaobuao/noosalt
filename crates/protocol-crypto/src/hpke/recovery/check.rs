use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
use protocol_types::recovery::RecoveryPublicKey;
use protocol_types::{IdentityProfileId, UserId};
use zeroize::Zeroizing;

use super::RecoveryReceivingKey;
use crate::hpke::{open_secret_bytes, random_seed, seal_secret_bytes};
use crate::{CryptoError, EntropySource};

/// Public expected initialization context, not evidence of held material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryMaterialBinding {
    pub user: UserId,
    pub profile: IdentityProfileId,
    pub public_key: RecoveryPublicKey,
}

/// A fresh, memory-only challenge. The setup transcript cannot be mistaken for
/// a backup envelope or persisted as a recovery bundle. Drop it to cancel.
pub struct RecoveryMaterialCheck {
    binding: RecoveryMaterialBinding,
    challenge: [u8; 32],
    expected: Zeroizing<[u8; 32]>,
    encapsulated: [u8; 32],
    ciphertext: [u8; 48],
}

/// One successful material round trip for an exact initialization binding.
/// This certifies neither independent custody nor current access or backup.
/// No secret or runtime decryption capability is retained in the result.
///
/// ```compile_fail
/// use protocol_crypto::{RecoveryMaterialBinding, VerifiedRecoveryMaterial};
/// fn forge(binding: RecoveryMaterialBinding) -> VerifiedRecoveryMaterial {
///     VerifiedRecoveryMaterial { binding }
/// }
/// ```
///
/// ```compile_fail
/// use protocol_crypto::VerifiedRecoveryMaterial;
/// use protocol_types::codec::WireValue;
/// fn restore(bytes: &[u8]) -> VerifiedRecoveryMaterial {
///     VerifiedRecoveryMaterial::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct VerifiedRecoveryMaterial {
    binding: RecoveryMaterialBinding,
}

impl RecoveryMaterialCheck {
    pub fn new(
        binding: RecoveryMaterialBinding,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, CryptoError> {
        let challenge = *random_seed(entropy)?;
        let expected = random_seed(entropy)?;
        let (info, aad) = transcript(binding, &challenge);
        let (encapsulated, ciphertext) = seal_secret_bytes(
            binding.public_key.as_bytes(),
            &info,
            &aad,
            &expected,
            entropy,
        )?;
        Ok(Self {
            binding,
            challenge,
            expected,
            encapsulated,
            ciphertext,
        })
    }

    pub fn binding(&self) -> RecoveryMaterialBinding {
        self.binding
    }

    /// Retry the same check without entropy or writes. The importing ceremony
    /// also verifies the phrase's signing identity, not just this KEM key.
    pub fn verify(
        &self,
        key: &RecoveryReceivingKey,
    ) -> Result<VerifiedRecoveryMaterial, CryptoError> {
        if key.public_key() != self.binding.public_key {
            return Err(CryptoError::EnvelopeMismatch);
        }
        let (info, aad) = transcript(self.binding, &self.challenge);
        let opened = open_secret_bytes(&key.0, &self.encapsulated, &self.ciphertext, &info, &aad)?;
        if blake3::Hash::from_bytes(*opened) != blake3::Hash::from_bytes(*self.expected) {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(VerifiedRecoveryMaterial {
            binding: self.binding,
        })
    }
}

impl VerifiedRecoveryMaterial {
    pub fn binding(&self) -> RecoveryMaterialBinding {
        self.binding
    }
}

fn transcript(binding: RecoveryMaterialBinding, challenge: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut encoder = Encoder::default();
    encoder.array(6);
    SchemaVersion.encode(&mut encoder);
    encoder.bytes(b"resource-recovery-material-check-v1");
    binding.user.encode(&mut encoder);
    binding.profile.encode(&mut encoder);
    binding.public_key.encode(&mut encoder);
    encoder.bytes(challenge);
    let info = encoder.into_bytes();
    let mut encoder = Encoder::default();
    encoder.array(2);
    encoder.bytes(b"resource-recovery-material-check-aad-v1");
    encoder.bytes(&info);
    (info, encoder.into_bytes())
}

#[cfg(test)]
mod tests;
