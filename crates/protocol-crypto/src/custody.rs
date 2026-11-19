use ed25519_dalek::SigningKey;
use protocol_types::codec::WireValue;
use protocol_types::recovery::{CustodyActor, CustodyReceiptClaimV1, SignedCustodyReceiptV1};
use protocol_types::{CustodianId, Ed25519Signature, Subject};

use crate::device::{generate_key, sign};
use crate::{
    CryptoError, DeviceSigner, DeviceSigningPurpose, EntropySource, SigningDomain,
    verify_ed25519_signature,
};

/// Restricted ciphertext-custody signing port; never holds read keys, domain
/// roles, or general device authentication authority.
pub trait CustodianSigner {
    fn custodian_id(&self) -> CustodianId;
    fn sign_custody_receipt(&self, canonical_body: &[u8]) -> Result<Ed25519Signature, CryptoError>;
}

/// Independent custodian signing secret; no cloning, logging or seed export.
///
/// ```compile_fail
/// use protocol_crypto::CustodianSigningKey;
/// fn copy(key: &CustodianSigningKey) -> CustodianSigningKey { key.clone() }
/// ```
pub struct CustodianSigningKey(SigningKey);

impl CustodianSigningKey {
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, CryptoError> {
        Ok(Self(generate_key(entropy)?))
    }
}

impl CustodianSigner for CustodianSigningKey {
    fn custodian_id(&self) -> CustodianId {
        CustodianId::from_bytes(self.0.verifying_key().to_bytes())
    }

    fn sign_custody_receipt(&self, canonical_body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        Ok(sign(
            &self.0,
            SigningDomain::CustodianReceipt,
            canonical_body,
        ))
    }
}

/// Sign a peer-device custody receipt after checking claim consistency and
/// signer identity before invoking the signing port.
pub fn sign_device_custody_receipt(
    claim: CustodyReceiptClaimV1,
    signer: &impl DeviceSigner,
) -> Result<SignedCustodyReceiptV1, CryptoError> {
    claim
        .validate()
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    let expected = CustodyActor::PeerDevice(Subject {
        user: claim.owner,
        device: signer.device_id(),
    });
    if claim.actor != expected {
        return Err(CryptoError::SigningKeyMismatch);
    }
    let body = claim.to_canonical_bytes();
    let signature = signer.sign_device(DeviceSigningPurpose::CustodyReceipt, &body)?;
    verify_ed25519_signature(
        signer.device_id().as_bytes(),
        SigningDomain::DeviceCustodyReceipt,
        &body,
        &signature,
    )?;
    Ok(SignedCustodyReceiptV1 { claim, signature })
}

/// Sign a dedicated ciphertext-custodian receipt after checking claim
/// consistency and custodian identity before invoking the signing port.
pub fn sign_custodian_receipt(
    claim: CustodyReceiptClaimV1,
    signer: &impl CustodianSigner,
) -> Result<SignedCustodyReceiptV1, CryptoError> {
    claim
        .validate()
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    if claim.actor != CustodyActor::Custodian(signer.custodian_id()) {
        return Err(CryptoError::SigningKeyMismatch);
    }
    let body = claim.to_canonical_bytes();
    let signature = signer.sign_custody_receipt(&body)?;
    verify_ed25519_signature(
        signer.custodian_id().as_bytes(),
        SigningDomain::CustodianReceipt,
        &body,
        &signature,
    )?;
    Ok(SignedCustodyReceiptV1 { claim, signature })
}

/// Verify only the purpose-separated Ed25519 signature and claim shape. Does
/// not establish target approval, live device enrollment, store independence,
/// or ongoing retention of the bundle and body objects.
pub fn verify_custody_receipt_signature(
    receipt: &SignedCustodyReceiptV1,
) -> Result<(), CryptoError> {
    receipt
        .claim
        .validate()
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    let body = receipt.claim.to_canonical_bytes();
    match receipt.claim.actor {
        CustodyActor::PeerDevice(subject) => verify_ed25519_signature(
            subject.device.as_bytes(),
            SigningDomain::DeviceCustodyReceipt,
            &body,
            &receipt.signature,
        ),
        CustodyActor::Custodian(custodian) => verify_ed25519_signature(
            custodian.as_bytes(),
            SigningDomain::CustodianReceipt,
            &body,
            &receipt.signature,
        ),
    }
}
