use std::fmt;

use resource_types::{InvitationId, PairingCeremonyId};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, EntropySource};

const PAIRING_ID_CONTEXT: &str = "resource-pairing-ceremony-id-v1";
const INVITATION_ID_CONTEXT: &str = "resource-domain-invitation-id-v1";
const PAIRING_MAC_CONTEXT: &str = "resource-pairing-ceremony-mac-v1";
const INVITATION_MAC_CONTEXT: &str = "resource-domain-invitation-mac-v1";

/// High-entropy out-of-band ceremony secret shared by pairing or invitation
/// carriers, zeroized on drop and never serialized over the unauthenticated wire.
///
/// ```compile_fail
/// use resource_crypto::CeremonySecret;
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
