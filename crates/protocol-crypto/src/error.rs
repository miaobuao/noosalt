use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    EntropyUnavailable,
    DomainMismatch,
    UnsupportedProfile,
    InvalidVerificationKey,
    InvalidSignature,
    SigningKeyMismatch,
    ObjectMismatch,
    InvalidCipherObject,
    AuthenticationFailed,
    EncryptionFailed,
    InvalidReceivingKey,
    EnvelopeMismatch,
    SecretCommitmentMismatch,
    IndexCommitmentMismatch,
    InvalidPrivateKey,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EntropyUnavailable => "secure randomness unavailable",
            Self::DomainMismatch => "domain does not match the expected domain",
            Self::UnsupportedProfile => "protocol profile does not match the pinned profile",
            Self::InvalidVerificationKey => "invalid, non-canonical or weak verification key",
            Self::InvalidSignature => "invalid signature",
            Self::SigningKeyMismatch => "signing key does not match the claimed author",
            Self::ObjectMismatch => "object does not match the authenticated descriptor",
            Self::InvalidCipherObject => "invalid cipher object shape or length",
            Self::AuthenticationFailed => "ciphertext authentication failed",
            Self::EncryptionFailed => "encryption failed",
            Self::InvalidReceivingKey => "invalid HPKE receiving key",
            Self::EnvelopeMismatch => "key envelope does not match the expected recipient",
            Self::SecretCommitmentMismatch => "phase secret does not match the signed commitment",
            Self::IndexCommitmentMismatch => "index key does not match the signed domain genesis",
            Self::InvalidPrivateKey => "private key does not match its protected binding",
        })
    }
}

impl std::error::Error for CryptoError {}
