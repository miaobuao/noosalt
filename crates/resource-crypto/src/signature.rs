use ed25519_dalek::{Signature, VerifyingKey};
use resource_types::Ed25519Signature;

use crate::CryptoError;

/// Purpose separation is independent from transport and content encryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningDomain {
    RecoveryAuthentication,
    LocalAuthentication,
    SessionAuthentication,
    DeviceRegistration,
    UserRequest,
    DomainRequest,
    ContentFact,
    UserControl,
    DomainControl,
    ManagementPossession,
    UserInitialization,
    UserRecovery,
    DomainRecovery,
}

impl SigningDomain {
    pub fn message(self, canonical_body: &[u8]) -> Vec<u8> {
        let domain: &[u8] = match self {
            Self::RecoveryAuthentication => b"resource-recovery-session-v1",
            Self::LocalAuthentication => b"resource-local-authentication-v1",
            Self::SessionAuthentication => b"resource-device-session-v1",
            Self::UserControl => b"resource-user-control-v1",
            Self::DeviceRegistration => b"resource-device-registration-v1",
            Self::UserRequest => b"resource-user-request-v1",
            Self::DomainRequest => b"resource-domain-request-v1",
            Self::ContentFact => b"resource-content-fact-v1",
            Self::DomainControl => b"resource-domain-control-v1",
            Self::ManagementPossession => b"resource-management-possession-v1",
            Self::UserInitialization => b"resource-user-initialization-v1",
            Self::UserRecovery => b"resource-user-recovery-v1",
            Self::DomainRecovery => b"resource-domain-recovery-v1",
        };
        let mut message = Vec::with_capacity(domain.len() + 32);
        message.extend_from_slice(domain);
        message.extend_from_slice(blake3::hash(canonical_body).as_bytes());
        message
    }
}

pub fn verify_ed25519_signature(
    public_key: &[u8; 32],
    domain: SigningDomain,
    canonical_body: &[u8],
    signature: &Ed25519Signature,
) -> Result<(), CryptoError> {
    let key =
        VerifyingKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidVerificationKey)?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != *public_key {
        return Err(CryptoError::InvalidVerificationKey);
    }
    key.verify_strict(
        &domain.message(canonical_body),
        &Signature::from_bytes(signature.as_bytes()),
    )
    .map_err(|_| CryptoError::InvalidSignature)
}
