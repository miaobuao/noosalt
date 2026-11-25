//! Pure Rust domain-separated cryptographic primitives.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::cbor::{Decoder, Encoder, WireValue};
use crate::error::{CoreError, DecodeError};
use crate::ids::{
    AccessDomainId, ChunkFingerprint, ContentHash, Ed25519Signature, ObjectId, ObjectNonce,
    RecordId, SubkeyId, TopicId, UserId,
};

#[derive(Clone)]
pub struct SymmetricKey(Zeroizing<[u8; 32]>);

impl SymmetricKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for SymmetricKey {
    fn eq(&self, other: &Self) -> bool {
        blake3::Hash::from_bytes(*self.0) == blake3::Hash::from_bytes(*other.0)
    }
}
impl Eq for SymmetricKey {}

#[derive(Clone)]
pub struct PhaseSecret(SymmetricKey);

impl PhaseSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SymmetricKey::from_bytes(bytes))
    }

    pub fn as_key(&self) -> &SymmetricKey {
        &self.0
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

#[derive(Clone)]
pub struct DomainIndexKey {
    domain: AccessDomainId,
    key: SymmetricKey,
}

impl DomainIndexKey {
    pub fn from_bytes(domain: AccessDomainId, bytes: [u8; 32]) -> Self {
        Self {
            domain,
            key: SymmetricKey::from_bytes(bytes),
        }
    }

    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn fingerprint(&self, plaintext: &[u8]) -> ChunkFingerprint {
        derive_chunk_fingerprint(&self.key, self.domain, plaintext)
    }

    pub fn verify(&self, plaintext: &[u8], expected: ChunkFingerprint) -> bool {
        let computed = self.fingerprint(plaintext);
        blake3::Hash::from_bytes(*computed.as_bytes())
            == blake3::Hash::from_bytes(*expected.as_bytes())
    }
}

#[derive(Clone)]
pub struct SigningKeyPair {
    seed: Zeroizing<[u8; 32]>,
    verifying_bytes: [u8; 32],
}

impl SigningKeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key().to_bytes();
        Self {
            seed: Zeroizing::new(seed),
            verifying_bytes: vk,
        }
    }

    pub const fn verifying_bytes(&self) -> [u8; 32] {
        self.verifying_bytes
    }

    pub fn sign(&self, purpose: &[u8], message: &[u8]) -> Ed25519Signature {
        let sk = SigningKey::from_bytes(&self.seed);
        let mut h = blake3::Hasher::new();
        h.update(purpose);
        h.update(message);
        let digest = h.finalize();
        let sig = sk.sign(digest.as_bytes());
        Ed25519Signature::from_bytes(sig.to_bytes())
    }
}

pub fn verify_ed25519(
    public_key: &[u8; 32],
    purpose: &[u8],
    message: &[u8],
    signature: &Ed25519Signature,
) -> Result<(), CoreError> {
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| CoreError::InvalidSignature)?;
    let sig = ed25519_dalek::Signature::from_bytes(signature.as_bytes());
    let mut h = blake3::Hasher::new();
    h.update(purpose);
    h.update(message);
    let digest = h.finalize();
    vk.verify(digest.as_bytes(), &sig)
        .map_err(|_| CoreError::InvalidSignature)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AeadBox {
    pub nonce: ObjectNonce,
    pub ciphertext: Vec<u8>,
}

impl WireValue for AeadBox {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.nonce.encode(encoder);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let nonce = ObjectNonce::decode(decoder)?;
        let ciphertext = decoder.bounded_bytes(5 * 1024 * 1024)?;
        Ok(Self { nonce, ciphertext })
    }
}

pub fn aead_encrypt(
    key: &SymmetricKey,
    nonce: ObjectNonce,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<AeadBox, CoreError> {
    let cipher = XChaCha20Poly1305::new(key.expose_secret().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce.as_bytes()),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadEncryptFailed)?;
    Ok(AeadBox { nonce, ciphertext })
}

pub fn aead_decrypt(
    key: &SymmetricKey,
    boxed: &AeadBox,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let cipher = XChaCha20Poly1305::new(key.expose_secret().into());
    let plain = cipher
        .decrypt(
            XNonce::from_slice(boxed.nonce.as_bytes()),
            Payload {
                msg: &boxed.ciphertext,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadDecryptFailed)?;
    Ok(Zeroizing::new(plain))
}

// ==================== LayeredKernel Domain-Separated Hash Formulas ====================

pub fn derive_object_id(domain: AccessDomainId, canonical_genesis_cbor: &[u8]) -> ObjectId {
    let mut h = blake3::Hasher::new();
    h.update(b"noosalt/object-id/v1");
    h.update(domain.as_bytes());
    h.update(canonical_genesis_cbor);
    ObjectId::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_record_aad(context_cbor: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"noosalt/record-aad/v1");
    h.update(context_cbor);
    *h.finalize().as_bytes()
}

pub fn derive_record_sig_msg(context_cbor: &[u8], ciphertext_cbor: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"noosalt/record-sig/v1");
    h.update(context_cbor);
    h.update(ciphertext_cbor);
    *h.finalize().as_bytes()
}

pub fn derive_record_id(signed_record_cbor: &[u8]) -> RecordId {
    let mut h = blake3::Hasher::new();
    h.update(b"noosalt/record-id/v1");
    h.update(signed_record_cbor);
    RecordId::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_subkey_id(
    domain: AccessDomainId,
    object: ObjectId,
    owner_user: UserId,
    nonce: &[u8; 32],
) -> SubkeyId {
    let mut h = blake3::Hasher::new();
    h.update(b"noosalt/subkey/v1");
    h.update(domain.as_bytes());
    h.update(object.as_bytes());
    h.update(owner_user.as_bytes());
    h.update(nonce);
    SubkeyId::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_content_hash(payload_bytes: &[u8]) -> ContentHash {
    let mut h = blake3::Hasher::new();
    h.update(b"noosalt/content-root/v1");
    h.update(payload_bytes);
    ContentHash::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_chunk_fingerprint(
    index_key: &SymmetricKey,
    domain: AccessDomainId,
    uncompressed_plaintext: &[u8],
) -> ChunkFingerprint {
    let mut h = blake3::Hasher::new_keyed(index_key.expose_secret());
    h.update(b"noosalt/chunk-fingerprint/v1");
    h.update(domain.as_bytes());
    h.update(&(uncompressed_plaintext.len() as u64).to_be_bytes());
    h.update(uncompressed_plaintext);
    ChunkFingerprint::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_topic_keys(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
) -> Result<(TopicId, SymmetricKey), CoreError> {
    let hk = Hkdf::<Sha256>::new(Some(domain.as_bytes()), phase_secret.expose_secret());
    let mut topic_bytes = [0u8; 32];
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    hk.expand(b"noosalt/gossip-topic-id/v1", &mut topic_bytes)
        .map_err(|_| CoreError::InvalidKeyMaterial)?;
    hk.expand(b"noosalt/gossip-topic-aead/v1", &mut *key_bytes)
        .map_err(|_| CoreError::InvalidKeyMaterial)?;
    Ok((
        TopicId::from_bytes(topic_bytes),
        SymmetricKey::from_bytes(*key_bytes),
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastCdcSplit {
    pub offset: usize,
    pub length: usize,
}

/// FastCDC v2020 content-defined chunking over uncompressed plaintext (256 KiB..=4 MiB, 1 MiB avg).
pub fn split_fastcdc(plaintext: &[u8]) -> Vec<FastCdcSplit> {
    if plaintext.is_empty() {
        return Vec::new();
    }
    let chunker = fastcdc::v2020::FastCDC::new(plaintext, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024);
    chunker
        .map(|c| FastCdcSplit {
            offset: c.offset,
            length: c.length,
        })
        .collect()
}
