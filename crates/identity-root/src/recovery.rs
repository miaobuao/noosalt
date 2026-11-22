use std::fmt;

use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use protocol_crypto::{
    CryptoError, RecoveryMaterialCheck, RecoveryReceivingKey, RecoverySigner,
    RecoverySigningPurpose, VerifiedRecoveryMaterial,
};
use protocol_types::recovery::RecoveryPublicKey;
use protocol_types::{Ed25519Signature, UserId};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::EntropySource;

const IDENTITY_SALT: &[u8] = b"resource-identity-v1";
const USER_ROOT_INFO: &[u8] = b"user-root-ed25519";
const RECOVERY_HPKE_INFO: &[u8] = b"recovery-hpke-ikm";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    EntropyUnavailable,
    UnsupportedPassphrase,
    InvalidWordCount,
    InvalidMnemonic,
    UserMismatch,
    InvalidRecoveryCard,
    UnsupportedRecoveryCardType,
    WeakRecoveryPassword,
    HintTooLong,
    WrongRecoveryPassword,
    Crypto(CryptoError),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EntropyUnavailable => "secure randomness unavailable",
            Self::UnsupportedPassphrase => "BIP39 passphrase must be empty",
            Self::InvalidWordCount => "exactly 24 English words required",
            Self::InvalidMnemonic => "invalid English mnemonic or checksum",
            Self::UserMismatch => "identity does not match the expected user",
            Self::InvalidRecoveryCard => "invalid or mismatched recovery card",
            Self::UnsupportedRecoveryCardType => "unsupported recovery card type",
            Self::WeakRecoveryPassword => "recovery password is too short",
            Self::HintTooLong => "recovery hint exceeds maximum length",
            Self::WrongRecoveryPassword => "incorrect recovery password",
            Self::Crypto(error) => return fmt::Display::fmt(error, f),
        })
    }
}

impl std::error::Error for IdentityError {}

/// Sensitive recovery material; intentionally neither Debug nor Clone.
///
/// This reconstructs only a root identity, never device keys or permissions.
/// Caller-owned import strings and deliberately displayed words remain the
/// caller's responsibility. Library internals and OS memory are not a vault.
///
/// ```compile_fail
/// use identity_root::RecoveryPhrase;
/// fn log(phrase: &RecoveryPhrase) {
///     println!("{phrase:?}");
/// }
/// ```
pub struct RecoveryPhrase {
    mnemonic: Mnemonic,
}

/// Deliberately exposed plaintext, wiped on drop and not implicitly printable.
pub struct RecoveryWords(Zeroizing<String>);

impl RecoveryWords {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl RecoveryPhrase {
    pub fn generate(entropy_source: &mut impl EntropySource) -> Result<Self, IdentityError> {
        let mut entropy = Zeroizing::new([0_u8; 32]);
        entropy_source
            .fill_256_bits(&mut entropy)
            .map_err(|_| IdentityError::EntropyUnavailable)?;
        Ok(Self {
            mnemonic: Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
                .map_err(|_| IdentityError::EntropyUnavailable)?,
        })
    }

    pub fn import(phrase: &str, passphrase: &str) -> Result<Self, IdentityError> {
        if !passphrase.is_empty() {
            return Err(IdentityError::UnsupportedPassphrase);
        }
        let normalized = Zeroizing::new(phrase.nfkd().collect::<String>());
        if normalized.split_whitespace().count() != 24 {
            return Err(IdentityError::InvalidWordCount);
        }
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
            .map_err(|_| IdentityError::InvalidMnemonic)?;
        Ok(Self { mnemonic })
    }

    /// Explicit plaintext disclosure for the recovery ceremony, not logging.
    pub fn expose_words(&self) -> RecoveryWords {
        RecoveryWords(Zeroizing::new(self.mnemonic.to_string()))
    }

    pub fn user_id(&self) -> UserId {
        UserId::from_bytes(self.root_signing_key().verifying_key().to_bytes())
    }

    pub fn recovery_public_key(&self) -> RecoveryPublicKey {
        self.recovery_receiving_key().public_key()
    }

    /// Only for initialization's restore check or an explicit recovery ceremony.
    /// Daily backup construction uses the genesis-bound public key instead.
    pub fn recovery_receiving_key(&self) -> RecoveryReceivingKey {
        RecoveryReceivingKey::derive(&self.derive_key(RECOVERY_HPKE_INFO))
    }

    /// Check explicitly imported material against the expected signing identity
    /// and a fresh recovery-only decryption challenge. This does not certify
    /// where the material was imported from or independently stored.
    pub fn verify_recovery_material(
        &self,
        check: &RecoveryMaterialCheck,
    ) -> Result<VerifiedRecoveryMaterial, IdentityError> {
        self.verify_user(check.binding().user)?;
        check
            .verify(&self.recovery_receiving_key())
            .map_err(IdentityError::Crypto)
    }

    /// A syntactically valid phrase for another user is not successful recovery.
    pub fn verify_user(&self, expected: UserId) -> Result<(), IdentityError> {
        if self.user_id() == expected {
            Ok(())
        } else {
            Err(IdentityError::UserMismatch)
        }
    }

    pub(crate) fn root_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.derive_key(USER_ROOT_INFO))
    }

    fn derive_key(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let seed = Zeroizing::new(self.mnemonic.to_seed_normalized(""));
        let mut key = Zeroizing::new([0_u8; 32]);
        if Hkdf::<Sha256>::new(Some(IDENTITY_SALT), seed.as_ref())
            .expand(info, key.as_mut())
            .is_err()
        {
            unreachable!("32 bytes is within the HKDF-SHA256 output bound");
        }
        key
    }
}

impl RecoverySigner for RecoveryPhrase {
    fn user_id(&self) -> UserId {
        self.user_id()
    }

    fn sign_recovery(
        &self,
        purpose: RecoverySigningPurpose,
        canonical_body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        let key = self.root_signing_key();
        Ok(Ed25519Signature::from_bytes(
            key.sign(&purpose.domain().message(canonical_body))
                .to_bytes(),
        ))
    }
}

#[cfg(test)]
mod tests;
