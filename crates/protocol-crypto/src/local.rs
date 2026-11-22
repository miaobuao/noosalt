use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use protocol_types::cipher::ObjectNonce;
use protocol_types::codec::{Encoder, WireValue};
use protocol_types::local::{EncryptedLocalRecordV1, LocalRecordBinding, LocalRecordPurpose};
use protocol_types::{LocalRecordId, LocalStoreId};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{AeadOpenedPlaintext, CryptoError, EntropySource};

/// Installation K_store, supplied only by an unlocked, protected host session.
/// This cryptographic value does not implement a platform key protector.
///
/// ```compile_fail
/// use protocol_crypto::LocalStoreKey;
/// fn leak(key: &LocalStoreKey) { println!("{key:?}"); }
/// ```
///
/// ```compile_fail
/// use protocol_crypto::LocalStoreKey;
/// fn copy(key: &LocalStoreKey) -> LocalStoreKey { key.clone() }
/// ```
pub struct LocalStoreKey(Zeroizing<[u8; 32]>);

impl LocalStoreKey {
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, CryptoError> {
        let mut key = Self::from_bytes([0; 32]);
        entropy
            .fill_256_bits(&mut key.0)
            .map_err(|_| CryptoError::EntropyUnavailable)?;
        Ok(key)
    }

    /// Import from a protected host store, not a device or object key.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Explicit disclosure only for host-protected key persistence.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    fn derive(&self, store: LocalStoreId, purpose: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut info = Encoder::default();
        info.array(2);
        store.encode(&mut info);
        info.bytes(purpose);
        let mut key = Zeroizing::new([0; 32]);
        if Hkdf::<Sha256>::new(Some(b"resource-local-store-v1"), self.expose_secret())
            .expand(&info.into_bytes(), &mut *key)
            .is_err()
        {
            unreachable!("32 bytes fit the HKDF-SHA256 output bound");
        }
        key
    }

    /// Repository keys reveal neither subjects nor operation IDs to storage.
    pub fn record_id(
        &self,
        store: LocalStoreId,
        purpose: LocalRecordPurpose,
        canonical_locator: &[u8],
    ) -> LocalRecordId {
        let key = self.derive(store, b"record-address");
        let mut encoder = Encoder::default();
        encoder.array(2);
        purpose.encode(&mut encoder);
        encoder.bytes(canonical_locator);
        LocalRecordId::from_bytes(*blake3::keyed_hash(&key, &encoder.into_bytes()).as_bytes())
    }
}

fn aad(binding: LocalRecordBinding) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(2);
    encoder.bytes(b"resource-local-record-v1");
    binding.encode(&mut encoder);
    encoder.into_bytes()
}

/// Every write uses fresh host entropy, including a retry after an IO error.
pub fn seal_local_record(
    key: &LocalStoreKey,
    binding: LocalRecordBinding,
    plaintext: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<EncryptedLocalRecordV1, CryptoError> {
    let mut random = Zeroizing::new([0; 32]);
    entropy
        .fill_256_bits(&mut random)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce = [0; 24];
    nonce.copy_from_slice(&random[..24]);
    let mut ciphertext = Zeroizing::new(plaintext.to_vec());
    let encryption_key = key.derive(binding.store, b"record-encryption");
    XChaCha20Poly1305::new((&*encryption_key).into())
        .encrypt_in_place(XNonce::from_slice(&nonce), &aad(binding), &mut *ciphertext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(EncryptedLocalRecordV1 {
        nonce: ObjectNonce::from_bytes(nonce),
        ciphertext: std::mem::take(&mut *ciphertext),
    })
}

pub fn open_local_record(
    key: &LocalStoreKey,
    binding: LocalRecordBinding,
    record: &EncryptedLocalRecordV1,
) -> Result<AeadOpenedPlaintext, CryptoError> {
    let tag_start = record
        .ciphertext
        .len()
        .checked_sub(16)
        .ok_or(CryptoError::InvalidCipherObject)?;
    let (ciphertext, tag) = record.ciphertext.split_at(tag_start);
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    let encryption_key = key.derive(binding.store, b"record-encryption");
    XChaCha20Poly1305::new((&*encryption_key).into())
        .decrypt_in_place_detached(
            XNonce::from_slice(record.nonce.as_bytes()),
            &aad(binding),
            &mut plaintext,
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(AeadOpenedPlaintext(plaintext))
}
