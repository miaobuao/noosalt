use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use resource_types::cipher::{
    CipherHeaderV1, CipherKind, CipherObjectV1, CipherProfile, ObjectNonce,
};
use resource_types::codec::WireValue;
use resource_types::{AccessDomainId, CanonicalSet, ObjectId};
use zeroize::Zeroizing;

use crate::{CryptoError, EntropySource};

/// One scoped object key; intentionally neither Debug nor Clone.
///
/// ```compile_fail
/// use resource_crypto::ObjectKey;
/// fn log(key: &ObjectKey) { println!("{key:?}"); }
/// ```
///
/// ```compile_fail
/// use resource_crypto::ObjectKey;
/// fn copy(key: &ObjectKey) -> ObjectKey { key.clone() }
/// ```
pub struct ObjectKey(Zeroizing<[u8; 32]>);

impl ObjectKey {
    /// Import only from an authenticated private descriptor or protected store.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Explicit disclosure for an encrypted private descriptor, never public metadata.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

pub struct SealedObject {
    pub object: CipherObjectV1,
    pub key: ObjectKey,
}

/// Expected public fields from the authenticated private object descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectBinding {
    pub object_id: ObjectId,
    pub domain_id: AccessDomainId,
    pub kind: CipherKind,
    pub plaintext_length: u64,
}

/// AEAD succeeded, but private manifest references, fingerprints and storage
/// structure still need validation. File payload bytes remain opaque.
pub struct AeadOpenedPlaintext(pub(crate) Zeroizing<Vec<u8>>);

impl AeadOpenedPlaintext {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Move into private work data, intentionally discarding the AEAD marker.
    /// There is no inverse constructor from deserialized plaintext.
    pub fn into_zeroizing_bytes(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

/// Each new object consumes independent entropy for its DEK and nonce.
/// Reuse is a caller-owned lookup of an existing object, never re-encryption.
pub fn seal_object(
    domain_id: AccessDomainId,
    kind: CipherKind,
    storage_children: CanonicalSet<ObjectId>,
    plaintext: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<SealedObject, CryptoError> {
    if kind == CipherKind::DataChunk && !storage_children.as_slice().is_empty() {
        return Err(CryptoError::InvalidCipherObject);
    }
    let mut key = ObjectKey::from_bytes([0; 32]);
    entropy
        .fill_256_bits(&mut key.0)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce_entropy = Zeroizing::new([0; 32]);
    entropy
        .fill_256_bits(&mut nonce_entropy)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce = [0; 24];
    nonce.copy_from_slice(&nonce_entropy[..24]);
    let header = CipherHeaderV1 {
        kind,
        domain_id,
        cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
        plaintext_length: plaintext.len() as u64,
        storage_children,
        nonce: ObjectNonce::from_bytes(nonce),
    };
    let mut ciphertext = Zeroizing::new(plaintext.to_vec());
    XChaCha20Poly1305::new(key.expose_secret().into())
        .encrypt_in_place(
            XNonce::from_slice(&nonce),
            &header.to_canonical_bytes(),
            &mut *ciphertext,
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(SealedObject {
        object: CipherObjectV1 {
            header,
            ciphertext: std::mem::take(&mut *ciphertext),
        },
        key,
    })
}

pub fn open_object(
    object: &CipherObjectV1,
    expected: ObjectBinding,
    key: &ObjectKey,
) -> Result<AeadOpenedPlaintext, CryptoError> {
    if object.id() != expected.object_id {
        return Err(CryptoError::ObjectMismatch);
    }
    let header = &object.header;
    if header.domain_id != expected.domain_id {
        return Err(CryptoError::DomainMismatch);
    }
    if header.kind != expected.kind || header.plaintext_length != expected.plaintext_length {
        return Err(CryptoError::ObjectMismatch);
    }
    object
        .validate()
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    let (ciphertext, tag) = object.ciphertext.split_at(object.ciphertext.len() - 16);
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    XChaCha20Poly1305::new(key.expose_secret().into())
        .decrypt_in_place_detached(
            XNonce::from_slice(header.nonce.as_bytes()),
            &header.to_canonical_bytes(),
            &mut plaintext,
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(AeadOpenedPlaintext(plaintext))
}
