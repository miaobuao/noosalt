use ed25519_dalek::{Signer, SigningKey};
use protocol_types::control::ControlScope;
use protocol_types::local::{EncryptedLocalRecordV1, LocalPrivateKeyId, LocalRecordBinding};
use protocol_types::{DeviceId, Ed25519Signature, ManagementKeyId, UserId};
use zeroize::Zeroizing;

use crate::{CryptoError, EntropySource, LocalStoreKey, ProtectablePrivateKey, SigningDomain};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceSigningPurpose {
    LocalAuthentication,
    SessionAuthentication,
    Registration,
    UserRequest,
    DomainRequest,
    ContentFact,
    CustodyReceipt,
    PairingOffer,
    PairingAuthentication,
    DomainInvitation,
    InvitationClaim,
    SignedGrant,
    BlindEnvelope,
    GossipRealtime,
}

impl DeviceSigningPurpose {
    pub const fn domain(self) -> SigningDomain {
        match self {
            Self::LocalAuthentication => SigningDomain::LocalAuthentication,
            Self::SessionAuthentication => SigningDomain::SessionAuthentication,
            Self::Registration => SigningDomain::DeviceRegistration,
            Self::UserRequest => SigningDomain::UserRequest,
            Self::DomainRequest => SigningDomain::DomainRequest,
            Self::ContentFact => SigningDomain::ContentFact,
            Self::CustodyReceipt => SigningDomain::DeviceCustodyReceipt,
            Self::PairingOffer => SigningDomain::PairingOffer,
            Self::PairingAuthentication => SigningDomain::PairingAuthentication,
            Self::DomainInvitation => SigningDomain::DomainInvitation,
            Self::InvitationClaim => SigningDomain::InvitationClaim,
            Self::SignedGrant => SigningDomain::SignedGrant,
            Self::BlindEnvelope => SigningDomain::BlindEnvelope,
            Self::GossipRealtime => SigningDomain::GossipRealtime,
        }
    }
}

/// Implemented by software or non-exportable platform keys, not by the UI.
/// Implementations use deterministic Ed25519: the same key, purpose and
/// canonical body must produce the same signature bytes on every retry.
pub trait DeviceSigner {
    fn device_id(&self) -> DeviceId;
    fn sign_device(
        &self,
        purpose: DeviceSigningPurpose,
        canonical_body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError>;
}

/// Independent device secret; no cloning, logging or naked seed import/export.
///
/// ```compile_fail
/// use protocol_crypto::DeviceSigningKey;
/// fn copy(key: &DeviceSigningKey) -> DeviceSigningKey { key.clone() }
/// ```
pub struct DeviceSigningKey(SigningKey);

impl DeviceSigningKey {
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, CryptoError> {
        Ok(Self(generate_key(entropy)?))
    }
}

impl DeviceSigner for DeviceSigningKey {
    fn device_id(&self) -> DeviceId {
        DeviceId::from_bytes(self.0.verifying_key().to_bytes())
    }

    fn sign_device(
        &self,
        purpose: DeviceSigningPurpose,
        canonical_body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        Ok(sign(&self.0, purpose.domain(), canonical_body))
    }
}

impl ProtectablePrivateKey for DeviceSigningKey {
    fn local_key_id(&self) -> LocalPrivateKeyId {
        LocalPrivateKeyId::DeviceSigning(self.device_id())
    }

    fn seal_local(
        &self,
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        entropy: &mut impl EntropySource,
    ) -> Result<EncryptedLocalRecordV1, CryptoError> {
        let seed = Zeroizing::new(self.0.to_bytes());
        crate::private_keys::seal(wrapping, binding, self.local_key_id(), &seed, entropy)
    }

    fn open_local(
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        expected: LocalPrivateKeyId,
        record: &EncryptedLocalRecordV1,
    ) -> Result<Self, CryptoError> {
        if !matches!(expected, LocalPrivateKeyId::DeviceSigning(_)) {
            return Err(CryptoError::InvalidPrivateKey);
        }
        let seed = crate::private_keys::open(wrapping, binding, expected, record)?;
        let key = Self(SigningKey::from_bytes(&seed));
        if key.local_key_id() != expected {
            return Err(CryptoError::InvalidPrivateKey);
        }
        Ok(key)
    }
}

pub trait ManagementSigner {
    fn scope(&self) -> ControlScope;
    fn public_key(&self) -> ManagementKeyId;
    fn sign_control(&self, canonical_body: &[u8]) -> Result<Ed25519Signature, CryptoError>;
    fn prove_possession(
        &self,
        canonical_appointment: &[u8],
    ) -> Result<Ed25519Signature, CryptoError>;
}

/// A fresh key for one scope. Host qualification is checked by control rules.
pub struct ManagementSigningKey {
    scope: ControlScope,
    key: SigningKey,
}

impl ManagementSigningKey {
    pub fn generate(
        scope: ControlScope,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            scope,
            key: generate_key(entropy)?,
        })
    }
}

impl ManagementSigner for ManagementSigningKey {
    fn scope(&self) -> ControlScope {
        self.scope
    }

    fn public_key(&self) -> ManagementKeyId {
        ManagementKeyId::from_bytes(self.key.verifying_key().to_bytes())
    }

    fn sign_control(&self, canonical_body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        let domain = match self.scope {
            ControlScope::User(_) => SigningDomain::UserControl,
            ControlScope::Domain(_) => SigningDomain::DomainControl,
        };
        Ok(sign(&self.key, domain, canonical_body))
    }

    fn prove_possession(
        &self,
        canonical_appointment: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        Ok(sign(
            &self.key,
            SigningDomain::ManagementPossession,
            canonical_appointment,
        ))
    }
}

impl ProtectablePrivateKey for ManagementSigningKey {
    fn local_key_id(&self) -> LocalPrivateKeyId {
        LocalPrivateKeyId::Management {
            scope: self.scope,
            key: self.public_key(),
        }
    }

    fn seal_local(
        &self,
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        entropy: &mut impl EntropySource,
    ) -> Result<EncryptedLocalRecordV1, CryptoError> {
        let seed = Zeroizing::new(self.key.to_bytes());
        crate::private_keys::seal(wrapping, binding, self.local_key_id(), &seed, entropy)
    }

    fn open_local(
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        expected: LocalPrivateKeyId,
        record: &EncryptedLocalRecordV1,
    ) -> Result<Self, CryptoError> {
        let LocalPrivateKeyId::Management { scope, .. } = expected else {
            return Err(CryptoError::InvalidPrivateKey);
        };
        let seed = crate::private_keys::open(wrapping, binding, expected, record)?;
        let key = Self {
            scope,
            key: SigningKey::from_bytes(&seed),
        };
        if key.local_key_id() != expected {
            return Err(CryptoError::InvalidPrivateKey);
        }
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoverySigningPurpose {
    SessionAuthentication,
    InitializeUser,
    RecoverUser,
    RecoverDomain,
}

impl RecoverySigningPurpose {
    pub const fn domain(self) -> SigningDomain {
        match self {
            Self::SessionAuthentication => SigningDomain::RecoveryAuthentication,
            Self::InitializeUser => SigningDomain::UserInitialization,
            Self::RecoverUser => SigningDomain::UserRecovery,
            Self::RecoverDomain => SigningDomain::DomainRecovery,
        }
    }
}

/// Recovery ceremonies only; daily device management uses ManagementSigner.
pub trait RecoverySigner {
    fn user_id(&self) -> UserId;
    fn sign_recovery(
        &self,
        purpose: RecoverySigningPurpose,
        canonical_body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError>;
}

pub(crate) fn generate_key(entropy: &mut impl EntropySource) -> Result<SigningKey, CryptoError> {
    let mut seed = Zeroizing::new([0; 32]);
    entropy
        .fill_256_bits(&mut seed)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    Ok(SigningKey::from_bytes(&seed))
}

pub(crate) fn sign(key: &SigningKey, domain: SigningDomain, body: &[u8]) -> Ed25519Signature {
    Ed25519Signature::from_bytes(key.sign(&domain.message(body)).to_bytes())
}
