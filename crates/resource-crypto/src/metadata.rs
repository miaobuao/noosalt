use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use resource_types::cipher::{CipherProfile, ObjectNonce};
use resource_types::codec::WireValue;
use resource_types::fact::{EncryptedFactMetadataV1, FactCipherHeaderV1, FactContextV1};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{AeadOpenedPlaintext, CryptoError, EntropySource, PhaseSecret};

fn metadata_key(secret: &PhaseSecret, context: &FactContextV1) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(b"resource-fact-metadata-v1"), secret.expose_secret())
        .expand(&context.to_canonical_bytes(), &mut *key)
        .expect("32 bytes fit the HKDF-SHA256 output bound");
    key
}

/// Encrypt private metadata, not an entire fact. The kernel must separately
/// establish the exact signed phase source, author, payload kind and legality.
/// A retry must reuse this result rather than draw another nonce.
pub fn seal_fact_metadata(
    secret: &PhaseSecret,
    context: FactContextV1,
    plaintext: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<EncryptedFactMetadataV1, CryptoError> {
    let mut random = Zeroizing::new([0; 32]);
    entropy
        .fill_256_bits(&mut random)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce = [0; 24];
    nonce.copy_from_slice(&random[..24]);
    let key = metadata_key(secret, &context);
    let header = FactCipherHeaderV1 {
        context,
        cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
        plaintext_length: plaintext.len() as u64,
        nonce: ObjectNonce::from_bytes(nonce),
    };
    let mut ciphertext = Zeroizing::new(plaintext.to_vec());
    XChaCha20Poly1305::new((&*key).into())
        .encrypt_in_place(
            XNonce::from_slice(header.nonce.as_bytes()),
            &header.to_canonical_bytes(),
            &mut *ciphertext,
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(EncryptedFactMetadataV1 {
        header,
        ciphertext: std::mem::take(&mut *ciphertext),
    })
}

/// Authenticated bytes only: no deserialized metadata or caller qualification
/// can be recovered by decoding the public ciphertext structure.
pub fn open_fact_metadata(
    secret: &PhaseSecret,
    encrypted: &EncryptedFactMetadataV1,
) -> Result<AeadOpenedPlaintext, CryptoError> {
    encrypted
        .validate()
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    let (ciphertext, tag) = encrypted
        .ciphertext
        .split_at(encrypted.ciphertext.len() - 16);
    let key = metadata_key(secret, &encrypted.header.context);
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    XChaCha20Poly1305::new((&*key).into())
        .decrypt_in_place_detached(
            XNonce::from_slice(encrypted.header.nonce.as_bytes()),
            &encrypted.header.to_canonical_bytes(),
            &mut plaintext,
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(AeadOpenedPlaintext(plaintext))
}
