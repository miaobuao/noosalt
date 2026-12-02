//! Pure Rust domain-separated cryptographic primitives.

use std::fmt;

use chacha20::ChaCha20Rng;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::aead::ChaCha20Poly1305 as HpkeChaCha20Poly1305;
use hpke::kdf::HkdfSha256 as HpkeHkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::SeedableRng;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::blob_compression::ChunkLogicalLen;
use crate::cbor::{Decoder, Encoder, WireValue};
use crate::error::{CoreError, DecodeError};
use crate::ids::{
    AccessDomainId, ChunkFingerprint, ContentHash, Ed25519Signature, Ed25519VerifyingId,
    HpkePublicKey, ObjectId, ObjectNonce, RecordId, SubkeyId, TopicId, UserId,
};

pub const AEAD_TAG_BYTES: usize = 16;
pub const MAX_AEAD_CIPHERTEXT_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_HPKE_CIPHERTEXT_BYTES: usize = 4 * 1024 * 1024 + 64;

/// Unrolled volatile zeroization for 32-byte key material (identical security to
/// `Zeroizing<[u8; 32]>` without byte-loop unwinding overhead during symbolic verification).
#[inline]
fn zeroize_bytes32(buf: &mut [u8; 32]) {
    buf[0].zeroize();
    buf[1].zeroize();
    buf[2].zeroize();
    buf[3].zeroize();
    buf[4].zeroize();
    buf[5].zeroize();
    buf[6].zeroize();
    buf[7].zeroize();
    buf[8].zeroize();
    buf[9].zeroize();
    buf[10].zeroize();
    buf[11].zeroize();
    buf[12].zeroize();
    buf[13].zeroize();
    buf[14].zeroize();
    buf[15].zeroize();
    buf[16].zeroize();
    buf[17].zeroize();
    buf[18].zeroize();
    buf[19].zeroize();
    buf[20].zeroize();
    buf[21].zeroize();
    buf[22].zeroize();
    buf[23].zeroize();
    buf[24].zeroize();
    buf[25].zeroize();
    buf[26].zeroize();
    buf[27].zeroize();
    buf[28].zeroize();
    buf[29].zeroize();
    buf[30].zeroize();
    buf[31].zeroize();
}

#[derive(Clone)]
pub struct SymmetricKey([u8; 32]);

impl Drop for SymmetricKey {
    fn drop(&mut self) {
        zeroize_bytes32(&mut self.0);
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymmetricKey([REDACTED])")
    }
}

impl SymmetricKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for SymmetricKey {
    fn eq(&self, other: &Self) -> bool {
        blake3::Hash::from_bytes(self.0) == blake3::Hash::from_bytes(other.0)
    }
}
impl Eq for SymmetricKey {}

#[derive(Clone, Eq, PartialEq)]
pub struct PhaseSecret(SymmetricKey);

impl fmt::Debug for PhaseSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PhaseSecret([REDACTED])")
    }
}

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

impl fmt::Debug for DomainIndexKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomainIndexKey")
            .field("domain", &self.domain)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl DomainIndexKey {
    fn from_derived_bytes(domain: AccessDomainId, bytes: [u8; 32]) -> Self {
        Self {
            domain,
            key: SymmetricKey::from_bytes(bytes),
        }
    }

    /// Cryptographically derives a domain-separated `DomainIndexKey` from a `PhaseSecret`,
    /// keeping the BLAKE3 keyed-MAC index key strictly separated from the XChaCha20-Poly1305 AEAD key.
    pub fn derive_from_phase_secret(domain: AccessDomainId, phase_secret: &PhaseSecret) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"spacekernel/domain-index-key/v1");
        h.update(domain.as_bytes());
        h.update(phase_secret.expose_secret());
        let derived = Zeroizing::new(*h.finalize().as_bytes());
        Self::from_derived_bytes(domain, *derived)
    }

    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn fingerprint(&self, plaintext: &[u8]) -> ChunkFingerprint {
        derive_chunk_fingerprint(&self.key, self.domain, plaintext)
    }
}

#[derive(Clone)]
pub struct SigningKeyPair {
    signing_key: SigningKey,
    verifying_bytes: [u8; 32],
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKeyPair([REDACTED])")
    }
}

impl SigningKeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut seed = Zeroizing::new(seed);
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key().to_bytes();
        seed.zeroize();
        Self {
            signing_key: sk,
            verifying_bytes: vk,
        }
    }

    pub const fn verifying_bytes(&self) -> [u8; 32] {
        self.verifying_bytes
    }

    pub fn sign(&self, purpose: &[u8], message: &[u8]) -> Ed25519Signature {
        let mut h = blake3::Hasher::new();
        h.update(purpose);
        h.update(message);
        let digest = h.finalize();
        let sig = self.signing_key.sign(digest.as_bytes());
        Ed25519Signature::from_bytes(sig.to_bytes())
    }
}

pub fn verify_ed25519(
    public_key: &impl Ed25519VerifyingId,
    purpose: &[u8],
    message: &[u8],
    signature: &Ed25519Signature,
) -> Result<(), CoreError> {
    let vk = VerifyingKey::from_bytes(public_key.verifying_bytes())
        .map_err(|_| CoreError::InvalidSignature)?;
    let sig = ed25519_dalek::Signature::from_bytes(signature.as_bytes());
    let mut h = blake3::Hasher::new();
    h.update(purpose);
    h.update(message);
    let digest = h.finalize();
    vk.verify_strict(digest.as_bytes(), &sig)
        .map_err(|_| CoreError::InvalidSignature)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AeadBox {
    nonce: ObjectNonce,
    ciphertext: Vec<u8>,
}

impl AeadBox {
    pub fn from_parts(nonce: ObjectNonce, ciphertext: Vec<u8>) -> Result<Self, DecodeError> {
        if ciphertext.len() < AEAD_TAG_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        if ciphertext.len() > MAX_AEAD_CIPHERTEXT_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self { nonce, ciphertext })
    }

    pub const fn nonce(&self) -> ObjectNonce {
        self.nonce
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn into_parts(self) -> (ObjectNonce, Vec<u8>) {
        (self.nonce, self.ciphertext)
    }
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
        let ciphertext = decoder.bounded_bytes(MAX_AEAD_CIPHERTEXT_BYTES)?;
        Self::from_parts(nonce, ciphertext)
    }
}

pub fn aead_encrypt(
    key: &SymmetricKey,
    nonce: ObjectNonce,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<AeadBox, CoreError> {
    if plaintext
        .len()
        .checked_add(AEAD_TAG_BYTES)
        .is_none_or(|n| n > MAX_AEAD_CIPHERTEXT_BYTES)
    {
        return Err(CoreError::AeadEncryptFailed);
    }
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
    AeadBox::from_parts(nonce, ciphertext).map_err(|_| CoreError::AeadEncryptFailed)
}

pub fn aead_decrypt(
    key: &SymmetricKey,
    boxed: &AeadBox,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    aead_decrypt_detached(key, boxed.nonce, &boxed.ciphertext, aad)
}

pub fn aead_decrypt_detached(
    key: &SymmetricKey,
    nonce: ObjectNonce,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if ciphertext.len() < AEAD_TAG_BYTES {
        return Err(CoreError::AeadDecryptFailed);
    }
    let cipher = XChaCha20Poly1305::new(key.expose_secret().into());
    let plain = cipher
        .decrypt(
            XNonce::from_slice(nonce.as_bytes()),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CoreError::AeadDecryptFailed)?;
    Ok(Zeroizing::new(plain))
}

// ==================== RFC 9180 HPKE (X25519 + HKDF-SHA256 + ChaCha20Poly1305) ====================

#[derive(Clone)]
pub struct HpkeKeyPair {
    private_key: <X25519HkdfSha256 as Kem>::PrivateKey,
    public_key: HpkePublicKey,
}

impl fmt::Debug for HpkeKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeKeyPair")
            .field("public_key", &self.public_key)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl HpkeKeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut seed = Zeroizing::new(seed);
        let (sk, pk) = X25519HkdfSha256::derive_keypair(&*seed);
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&pk.to_bytes());
        seed.zeroize();
        Self {
            private_key: sk,
            public_key: HpkePublicKey::from_bytes(pk_bytes),
        }
    }

    pub const fn public_key(&self) -> HpkePublicKey {
        self.public_key
    }

    pub fn open(
        &self,
        boxed: &HpkeBox,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let encapped = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&boxed.encapsulated)
            .map_err(|_| CoreError::AeadDecryptFailed)?;
        let plain =
            hpke::single_shot_open::<HpkeChaCha20Poly1305, HpkeHkdfSha256, X25519HkdfSha256>(
                &OpModeR::Base,
                &self.private_key,
                &encapped,
                info,
                &boxed.ciphertext,
                aad,
            )
            .map_err(|_| CoreError::AeadDecryptFailed)?;
        Ok(Zeroizing::new(plain))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HpkeBox {
    encapsulated: [u8; 32],
    ciphertext: Vec<u8>,
}

impl HpkeBox {
    pub fn from_parts(encapsulated: [u8; 32], ciphertext: Vec<u8>) -> Result<Self, DecodeError> {
        if ciphertext.len() < AEAD_TAG_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        if ciphertext.len() > MAX_HPKE_CIPHERTEXT_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self {
            encapsulated,
            ciphertext,
        })
    }

    pub const fn encapsulated(&self) -> &[u8; 32] {
        &self.encapsulated
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    pub fn into_parts(self) -> ([u8; 32], Vec<u8>) {
        (self.encapsulated, self.ciphertext)
    }
}

impl WireValue for HpkeBox {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.encapsulated);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let encapsulated = decoder.fixed_bytes()?;
        let ciphertext = decoder.bounded_bytes(MAX_HPKE_CIPHERTEXT_BYTES)?;
        Self::from_parts(encapsulated, ciphertext)
    }
}

/// Deterministic single-shot RFC 9180 HPKE seal (caller supplies 32B ephemeral seed from `EnvPort`).
pub fn hpke_seal(
    recipient_pk: &HpkePublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ephemeral_seed: [u8; 32],
) -> Result<HpkeBox, CoreError> {
    if plaintext
        .len()
        .checked_add(AEAD_TAG_BYTES)
        .is_none_or(|n| n > MAX_HPKE_CIPHERTEXT_BYTES)
    {
        return Err(CoreError::AeadEncryptFailed);
    }
    let pk = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(recipient_pk.as_bytes())
        .map_err(|_| CoreError::InvalidKeyMaterial)?;
    let mut rng = ChaCha20Rng::from_seed(ephemeral_seed);
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<
        HpkeChaCha20Poly1305,
        HpkeHkdfSha256,
        X25519HkdfSha256,
    >(&OpModeS::Base, &pk, info, plaintext, aad, &mut rng)
    .map_err(|_| CoreError::AeadEncryptFailed)?;
    let mut encapsulated = [0u8; 32];
    encapsulated.copy_from_slice(&encapped.to_bytes());
    HpkeBox::from_parts(encapsulated, ciphertext).map_err(|_| CoreError::AeadEncryptFailed)
}

/// Pure domain-separated BLAKE3 digest over length-prefixed slices.
pub fn domain_separated_hash(purpose: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(purpose);
    for p in parts {
        h.update(&(p.len() as u64).to_be_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

// ==================== Domain-Separated Hash Formulas ====================

pub fn derive_object_id(domain: AccessDomainId, canonical_genesis_cbor: &[u8]) -> ObjectId {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/object-id/v1");
    h.update(domain.as_bytes());
    h.update(canonical_genesis_cbor);
    ObjectId::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_object_id_wire(domain: AccessDomainId, genesis: &impl WireValue) -> ObjectId {
    let mut enc = Encoder::with_capacity(128);
    genesis.encode(&mut enc);
    derive_object_id(domain, enc.as_bytes())
}

pub fn derive_record_aad(context_cbor: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/record-aad/v1");
    h.update(context_cbor);
    *h.finalize().as_bytes()
}

pub fn derive_record_aad_wire(context: &impl WireValue) -> [u8; 32] {
    let mut enc = Encoder::with_capacity(192);
    context.encode(&mut enc);
    derive_record_aad(enc.as_bytes())
}

pub fn derive_record_sig_msg(context_cbor: &[u8], ciphertext_cbor: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/record-sig/v1");
    h.update(context_cbor);
    h.update(ciphertext_cbor);
    *h.finalize().as_bytes()
}

pub fn derive_record_sig_msg_wire(
    context: &impl WireValue,
    ciphertext: &impl WireValue,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/record-sig/v1");
    let mut enc = Encoder::with_capacity(256);
    context.encode(&mut enc);
    ciphertext.encode(&mut enc);
    h.update(enc.as_bytes());
    *h.finalize().as_bytes()
}

pub fn derive_record_id(signed_record_cbor: &[u8]) -> RecordId {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/record-id/v1");
    h.update(signed_record_cbor);
    RecordId::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_record_id_wire(signed_record: &impl WireValue) -> RecordId {
    let mut enc = Encoder::with_capacity(256);
    signed_record.encode(&mut enc);
    derive_record_id(enc.as_bytes())
}

pub fn derive_subkey_id(
    domain: AccessDomainId,
    object: ObjectId,
    owner_user: UserId,
    nonce: &[u8; 32],
) -> SubkeyId {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/subkey/v1");
    h.update(domain.as_bytes());
    h.update(object.as_bytes());
    h.update(owner_user.as_bytes());
    h.update(nonce);
    SubkeyId::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_content_hash(payload_bytes: &[u8]) -> ContentHash {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/content-root/v1");
    h.update(payload_bytes);
    ContentHash::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_content_hash_wire(value: &impl WireValue) -> ContentHash {
    let mut enc = Encoder::with_capacity(256);
    value.encode(&mut enc);
    derive_content_hash(enc.as_bytes())
}

/// Streaming content-hash over multiple contiguous slices (avoids multi-MiB temporary buffers
/// for large `CipherObjectV1` chunks while producing the exact same digest as `derive_content_hash`).
pub fn derive_content_hash_parts(parts: &[&[u8]]) -> ContentHash {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/content-root/v1");
    for part in parts {
        h.update(part);
    }
    ContentHash::from_bytes(*h.finalize().as_bytes())
}

fn derive_chunk_fingerprint(
    index_key: &SymmetricKey,
    domain: AccessDomainId,
    uncompressed_plaintext: &[u8],
) -> ChunkFingerprint {
    let mut h = blake3::Hasher::new_keyed(index_key.expose_secret());
    h.update(b"spacekernel/chunk-fingerprint/v1");
    h.update(domain.as_bytes());
    h.update(&(uncompressed_plaintext.len() as u64).to_be_bytes());
    h.update(uncompressed_plaintext);
    ChunkFingerprint::from_bytes(*h.finalize().as_bytes())
}

pub fn derive_phase_secret_commit(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
) -> ContentHash {
    let mut h = blake3::Hasher::new();
    h.update(b"spacekernel/phase-secret-commit/v1");
    h.update(domain.as_bytes());
    h.update(phase_secret.expose_secret());
    ContentHash::from_bytes(*h.finalize().as_bytes())
}

/// Gossip topic scope within an `AccessDomain`.
/// - `DomainRoot`: primary domain mesh carrying `StateDigest`, `RecordPush`, `BlobWant`/`BlobHave`,
///   and domain-wide ephemeral messages.
/// - `Object(ObjectId)`: HKDF-separated sub-topic for per-object realtime collaboration, rotating
///   automatically whenever `PhaseSecret` rotates.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TopicScope {
    DomainRoot,
    Object(ObjectId),
}

pub fn derive_scoped_topic_keys(
    domain: AccessDomainId,
    scope: TopicScope,
    phase_secret: &PhaseSecret,
) -> Result<(TopicId, SymmetricKey), CoreError> {
    let hk = Hkdf::<Sha256>::new(Some(domain.as_bytes()), phase_secret.expose_secret());
    let mut topic_bytes = [0u8; 32];
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    match scope {
        TopicScope::DomainRoot => {
            hk.expand(b"spacekernel/gossip-topic-id/v1", &mut topic_bytes)
                .map_err(|_| CoreError::InvalidKeyMaterial)?;
            hk.expand(b"spacekernel/gossip-topic-aead/v1", &mut *key_bytes)
                .map_err(|_| CoreError::InvalidKeyMaterial)?;
        }
        TopicScope::Object(object_id) => {
            let mut id_info = Vec::with_capacity(64);
            id_info.extend_from_slice(b"spacekernel/gossip-obj-topic-id/v1");
            id_info.extend_from_slice(object_id.as_bytes());
            hk.expand(&id_info, &mut topic_bytes)
                .map_err(|_| CoreError::InvalidKeyMaterial)?;

            let mut aead_info = Vec::with_capacity(66);
            aead_info.extend_from_slice(b"spacekernel/gossip-obj-topic-aead/v1");
            aead_info.extend_from_slice(object_id.as_bytes());
            hk.expand(&aead_info, &mut *key_bytes)
                .map_err(|_| CoreError::InvalidKeyMaterial)?;
        }
    }
    Ok((
        TopicId::from_bytes(topic_bytes),
        SymmetricKey::from_bytes(*key_bytes),
    ))
}

pub fn derive_topic_keys(
    domain: AccessDomainId,
    phase_secret: &PhaseSecret,
) -> Result<(TopicId, SymmetricKey), CoreError> {
    derive_scoped_topic_keys(domain, TopicScope::DomainRoot, phase_secret)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastCdcSplit {
    offset: usize,
    length: ChunkLogicalLen,
}

impl FastCdcSplit {
    pub const fn offset(&self) -> usize {
        self.offset
    }

    pub const fn length(&self) -> usize {
        self.length.as_usize()
    }

    pub const fn logical_len(&self) -> ChunkLogicalLen {
        self.length
    }
}

/// FastCDC v2020 content-defined chunking over uncompressed plaintext (256 KiB..=4 MiB, 1 MiB avg).
pub fn split_fastcdc(plaintext: &[u8]) -> Vec<FastCdcSplit> {
    if plaintext.is_empty() {
        return Vec::new();
    }
    let chunker = fastcdc::v2020::FastCDC::new(plaintext, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024);
    chunker
        .filter_map(|c| {
            ChunkLogicalLen::try_from_usize(c.length)
                .ok()
                .map(|length| FastCdcSplit {
                    offset: c.offset,
                    length,
                })
        })
        .collect()
}
