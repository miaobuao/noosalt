use ed25519_dalek::{Signature, VerifyingKey};
use protocol_types::Ed25519Signature;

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
    DeviceCustodyReceipt,
    CustodianReceipt,
    PairingOffer,
    PairingAuthentication,
    DomainInvitation,
    InvitationClaim,
    SignedGrant,
    GrantTicketClaim,
    BlindEnvelope,
    GossipRealtime,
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
            Self::DeviceCustodyReceipt => b"resource-device-custody-receipt-v1",
            Self::CustodianReceipt => b"resource-custodian-receipt-v1",
            Self::PairingOffer => b"resource-pairing-offer-v1",
            Self::PairingAuthentication => b"resource-pairing-session-v1",
            Self::DomainInvitation => b"resource-domain-invitation-v1",
            Self::InvitationClaim => b"resource-invitation-claim-v1",
            Self::SignedGrant => b"noosalt:signed-grant:v1",
            Self::GrantTicketClaim => b"noosalt:grant-ticket-claim:v1",
            Self::BlindEnvelope => b"noosalt:blind-envelope-sig:v1",
            Self::GossipRealtime => b"noosalt:gossip-realtime:v1",
        };
        let mut message = Vec::with_capacity(domain.len() + 32);
        message.extend_from_slice(domain);
        message.extend_from_slice(blake3::hash(canonical_body).as_bytes());
        message
    }
}

pub fn verify_ed25519_public_key(public_key: &[u8; 32]) -> Result<(), CryptoError> {
    let _ = parse_verifying_key(public_key)?;
    Ok(())
}

fn parse_verifying_key(public_key: &[u8; 32]) -> Result<VerifyingKey, CryptoError> {
    let key =
        VerifyingKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidVerificationKey)?;
    if key.is_weak() || key.to_edwards().compress().to_bytes() != *public_key {
        return Err(CryptoError::InvalidVerificationKey);
    }
    Ok(key)
}

pub fn verify_ed25519_signature(
    public_key: &[u8; 32],
    domain: SigningDomain,
    canonical_body: &[u8],
    signature: &Ed25519Signature,
) -> Result<(), CryptoError> {
    let key = parse_verifying_key(public_key)?;
    key.verify_strict(
        &domain.message(canonical_body),
        &Signature::from_bytes(signature.as_bytes()),
    )
    .map_err(|_| CryptoError::InvalidSignature)
}
