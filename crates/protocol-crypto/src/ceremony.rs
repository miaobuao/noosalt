use std::fmt;

use ed25519_dalek::SigningKey;
use protocol_types::{Ed25519Signature, InvitationId, PairingCeremonyId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, EntropySource, SigningDomain, verify_ed25519_signature};

const PAIRING_ID_CONTEXT: &str = "resource-pairing-ceremony-id-v1";
const INVITATION_ID_CONTEXT: &str = "resource-domain-invitation-id-v1";
const PAIRING_MAC_CONTEXT: &str = "resource-pairing-ceremony-mac-v1";
const INVITATION_MAC_CONTEXT: &str = "resource-domain-invitation-mac-v1";
const GRANT_TICKET_SIGNING_CONTEXT: &str = "resource-grant-ticket-signing-v1";

/// High-entropy out-of-band ceremony secret shared by pairing or invitation
/// carriers, zeroized on drop and never serialized over the unauthenticated wire.
///
/// ```compile_fail
/// use protocol_crypto::CeremonySecret;
/// fn copy(secret: &CeremonySecret) -> CeremonySecret { secret.clone() }
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CeremonySecret([u8; 32]);

impl CeremonySecret {
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        entropy
            .fill_256_bits(&mut bytes)
            .map_err(|_| CryptoError::EntropyUnavailable)?;
        Ok(Self(*bytes))
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn pairing_ceremony_id(&self) -> PairingCeremonyId {
        PairingCeremonyId::from_bytes(blake3::derive_key(PAIRING_ID_CONTEXT, &self.0))
    }

    pub fn invitation_id(&self) -> InvitationId {
        InvitationId::from_bytes(blake3::derive_key(INVITATION_ID_CONTEXT, &self.0))
    }

    pub fn sign_pairing_mac(&self, transcript: &[u8]) -> [u8; 32] {
        self.compute_mac(PAIRING_MAC_CONTEXT, transcript)
    }

    pub fn verify_pairing_mac(&self, transcript: &[u8], mac: &[u8; 32]) -> Result<(), CryptoError> {
        self.verify_mac(PAIRING_MAC_CONTEXT, transcript, mac)
    }

    pub fn sign_invitation_mac(&self, transcript: &[u8]) -> [u8; 32] {
        self.compute_mac(INVITATION_MAC_CONTEXT, transcript)
    }

    pub fn verify_invitation_mac(
        &self,
        transcript: &[u8],
        mac: &[u8; 32],
    ) -> Result<(), CryptoError> {
        self.verify_mac(INVITATION_MAC_CONTEXT, transcript, mac)
    }

    fn ticket_signing_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key(GRANT_TICKET_SIGNING_CONTEXT, &self.0))
    }

    /// Derive the public verification key committed into a `SignedGrantV1` for
    /// out-of-band ticket proof-of-possession without exposing the ceremony secret.
    pub fn ticket_public_key(&self) -> [u8; 32] {
        let seed = self.ticket_signing_seed();
        SigningKey::from_bytes(&seed).verifying_key().to_bytes()
    }

    /// Sign an invitation claim transcript under `SigningDomain::GrantTicketClaim`.
    pub fn sign_grant_ticket_claim(&self, message: &[u8]) -> Ed25519Signature {
        let seed = self.ticket_signing_seed();
        let key = SigningKey::from_bytes(&seed);
        crate::device::sign(&key, SigningDomain::GrantTicketClaim, message)
    }

    /// Verify a claimer's ticket signature against the public key embedded in `SignedGrantV1`.
    pub fn verify_grant_ticket_claim(
        ticket_public_key: &[u8; 32],
        message: &[u8],
        signature: &Ed25519Signature,
    ) -> Result<(), CryptoError> {
        verify_ed25519_signature(
            ticket_public_key,
            SigningDomain::GrantTicketClaim,
            message,
            signature,
        )
    }

    fn compute_mac(&self, context: &str, transcript: &[u8]) -> [u8; 32] {
        let key = Zeroizing::new(blake3::derive_key(context, &self.0));
        *blake3::keyed_hash(&key, transcript).as_bytes()
    }

    fn verify_mac(
        &self,
        context: &str,
        transcript: &[u8],
        mac: &[u8; 32],
    ) -> Result<(), CryptoError> {
        let key = Zeroizing::new(blake3::derive_key(context, &self.0));
        let expected = blake3::keyed_hash(&key, transcript);
        if expected == blake3::Hash::from_bytes(*mac) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

impl PartialEq for CeremonySecret {
    fn eq(&self, other: &Self) -> bool {
        blake3::Hash::from_bytes(self.0) == blake3::Hash::from_bytes(other.0)
    }
}

impl Eq for CeremonySecret {}

impl fmt::Debug for CeremonySecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CeremonySecret([REDACTED])")
    }
}
