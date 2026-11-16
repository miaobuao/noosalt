use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use resource_types::cipher::{CipherProfile, ObjectNonce};
use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::recovery::{
    EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1, RecoveryPublicKey,
};
use zeroize::Zeroizing;

use crate::{
    AeadOpenedPlaintext, CryptoError, EntropySource, RecoveryBundleKey, RecoveryReceivingKey,
    open_recovery_key_envelope, seal_recovery_key_envelope,
};

/// Construct a fresh immutable encrypted recovery payload using only the verified
/// recipient public key. The payload format and its complete recovery closure
/// belong to the caller. No root secret, author proof or storage IO is involved.
/// Persist and retry the returned bytes, rather than re-encrypting an uncertain
/// write under the same backup intent.
pub fn seal_recovery_bundle(
    context: &RecoveryEnvelopeContextV1,
    recipient: RecoveryPublicKey,
    plaintext: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<EncryptedRecoveryBundleV1, CryptoError> {
    let key = RecoveryBundleKey::generate(entropy)?;
    let envelope = seal_recovery_key_envelope(context, recipient, &key, entropy)?;
    let mut random = Zeroizing::new([0; 32]);
    entropy
        .fill_256_bits(&mut random)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce = [0; 24];
    nonce.copy_from_slice(&random[..24]);
    let mut bundle = EncryptedRecoveryBundleV1 {
        context: context.clone(),
        cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
        nonce: ObjectNonce::from_bytes(nonce),
        envelope,
        ciphertext: Vec::new(),
    };
    let mut ciphertext = Zeroizing::new(plaintext.to_vec());
    XChaCha20Poly1305::new(key.expose_secret().into())
        .encrypt_in_place(XNonce::from_slice(&nonce), &aad(&bundle), &mut *ciphertext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    bundle.ciphertext = std::mem::take(&mut *ciphertext);
    Ok(bundle)
}

/// The expected binding comes from trusted recovery selection, not this bundle.
/// Successful AEAD/HPKE opening does not authenticate an author: anyone with the
/// public recovery key can construct a bundle. Validate original signed evidence
/// and the full recovery closure before reporting restoration or protection.
pub fn open_recovery_bundle(
    expected: &RecoveryEnvelopeContextV1,
    recipient: RecoveryPublicKey,
    key: &RecoveryReceivingKey,
    bundle: &EncryptedRecoveryBundleV1,
) -> Result<AeadOpenedPlaintext, CryptoError> {
    if &bundle.context != expected {
        return Err(CryptoError::EnvelopeMismatch);
    }
    bundle
        .validate()
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    let key = open_recovery_key_envelope(expected, recipient, key, &bundle.envelope)?;
    let (ciphertext, tag) = bundle.ciphertext.split_at(bundle.ciphertext.len() - 16);
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    XChaCha20Poly1305::new(key.expose_secret().into())
        .decrypt_in_place_detached(
            XNonce::from_slice(bundle.nonce.as_bytes()),
            &aad(bundle),
            &mut plaintext,
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(AeadOpenedPlaintext(plaintext))
}

fn aad(bundle: &EncryptedRecoveryBundleV1) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(6);
    SchemaVersion.encode(&mut encoder);
    encoder.bytes(b"resource-recovery-bundle-v1");
    bundle.context.encode(&mut encoder);
    bundle.cipher_profile.encode(&mut encoder);
    bundle.nonce.encode(&mut encoder);
    bundle.envelope.encode(&mut encoder);
    encoder.into_bytes()
}
