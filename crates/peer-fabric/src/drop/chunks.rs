//! Outer blind-encrypted `BlindChunk` file chunk hosting, physical dual-pool fair-share
//! isolation, deterministic adaptive dynamic PoW, hybrid same-account + Access Token admission,
//! sealed local token management, and automatic background push / transparent fallback fetch.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::Arc;

use bytes::Bytes;
use n0_future::join_all;
use node_substrate::{
    AEAD_TAG_BYTES, AccessDomainId, BlobChunkId, BlobManifestV1, BlobRef, CanonicalSubnetPrefix,
    CipherObjectV1, ContentHash, CoreError, DecodeError, Decoder, DeviceRef, DomainControlId,
    Ed25519PublicKey, Ed25519Signature, Encoder, EndpointId, FabricKvOp, HalError, KernelError,
    LocalNode, ManifestBranchNodeV1, ManifestBranchRef, NodeError, ObjectNonce, PhaseSecret,
    RecordId, STORAGE_VERSION_V1, SchemaVersion, SigningKeyPair, StorageGateAction, SymmetricKey,
    UserDeviceStatus, WireValue, aead_decrypt_detached, aead_encrypt_detached, derive_content_hash,
    derive_phase_secret_commit, domain_separated_hash, evaluate_numeric_storage_gate,
    open_manifest_branch, storage_gate_error_to_hal, verify_ed25519,
};
use zeroize::Zeroizing;

use super::bucket::has_leading_zero_bits;
use super::{
    BLIND_DATA_CHUNK_REPLICATION_K, BLIND_MANIFEST_REPLICATION_K, BlindAccessTokenPair,
    BlindAccessTokenProofV1, BlindAccountDeviceProofV1, BlindAdmissionCredentialV1,
    BlindChunkGetReq, BlindChunkGetResp, BlindChunkPutReq, BlindChunkPutResp,
    BlindChunkQuotaPolicy, BlindCustodianAccessPolicy, BlindDropCustodianMode, BlindDropStreamKind,
    BlindMailboxSubAuth, DEFAULT_BLIND_CHUNK_BASE_POW_BITS, DHT_DEFAULT_REPLICATION_K,
    DedicatedBlindNodeConfig, DhtNodeId, MAX_BLIND_ACCESS_TOKENS, MAX_BLIND_CHUNK_CIPHERTEXT_BYTES,
    MAX_BLIND_CHUNKS_TOTAL, MAX_BLIND_TOKEN_LABEL_BYTES, MAX_CLIENT_BLIND_POW_BITS,
    PURPOSE_BLIND_CHUNK_AAD, PURPOSE_BLIND_CHUNK_AEAD, PURPOSE_BLIND_CHUNK_KEY,
    PURPOSE_BLIND_CHUNK_NONCE, PURPOSE_BLIND_CHUNK_PIN_ID, PURPOSE_BLIND_CHUNK_POW,
    PURPOSE_BLIND_CHUNK_SIG, PURPOSE_BLIND_CHUNK_WRITE, SCAN_PAGE_LIMIT,
    compute_blind_access_token_tag,
};
use crate::engine::{FabricBucket, FabricError, FabricNode, PREAMBLE_TIMEOUT_MS};
use crate::wire::{DropTtlMs, StorageClass};

pub(crate) const SEALED_KEY_BLIND_ACCESS_TOKENS: &[u8] = b"blind_access_tokens_v1";

const PURPOSE_BLIND_OP_DROP_PUT: &[u8] = b"spacekernel/blind-op-drop-put/v1";
const PURPOSE_BLIND_OP_SUBSCRIBE: &[u8] = b"spacekernel/blind-op-subscribe/v1";
const PURPOSE_BLIND_OP_CHUNK_PUT: &[u8] = b"spacekernel/blind-op-chunk-put/v1";
const PURPOSE_BLIND_OP_CHUNK_GET: &[u8] = b"spacekernel/blind-op-chunk-get/v1";
const PURPOSE_BLIND_CHUNK_WORM_DIGEST: &[u8] = b"spacekernel/blind-chunk-worm/v1";

/// Sliding window for adaptive dynamic PoW pressure tracking (60s monotonic).
pub const ADAPTIVE_POW_WINDOW_MS: u64 = 60_000;
/// Bounded source tracking table cap in [`AdaptivePowController`] (anti-OOM).
const MAX_ADAPTIVE_POW_TRACKED_SOURCES: usize = 4_096;
/// Bounded per-key sliding history depth in [`AdaptivePowController`].
const MAX_ADAPTIVE_POW_HISTORY_PER_KEY: usize = 512;
/// Bounded concurrency for background blind file chunk pushes (node-wide cap).
pub(crate) const MAX_CONCURRENT_BLIND_CHUNK_UPLOADS: usize = 4;
/// Bounded tracking set for already-auto-pushed blind chunk keys.
const MAX_PUSHED_BLIND_CHUNKS_CACHE: usize = 16_384;
/// Tight pre-decode frame cap for inbound `BlindChunkGetReq` control frames.
const MAX_BLIND_CHUNK_GET_REQ_BYTES: usize = 4 * 1024;
/// Tight pre-decode frame cap for `BlindChunkPutResp` control frames.
const MAX_BLIND_CHUNK_PUT_RESP_BYTES: usize = 256;
/// Tight pre-decode frame cap for `BlindChunkPutReq` / `BlindChunkGetResp` payload frames.
const MAX_BLIND_CHUNK_FRAME_BYTES: usize = MAX_BLIND_CHUNK_CIPHERTEXT_BYTES + 4096;
/// Maximum historical domain phases probed per blind chunk fallback pass (newest-first).
const MAX_BLIND_FALLBACK_PHASES: usize = 8;
/// PoW difficulty threshold above which native clients offload solving to `spawn_blocking`.
#[cfg(not(target_arch = "wasm32"))]
const SPAWN_BLOCKING_POW_MIN_BITS: u8 = 16;

/// Constant-time 32-byte equality check (blocks timing side-channels on Access Token tags).
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

fn is_valid_token_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_BLIND_TOKEN_LABEL_BYTES
        && !label.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

#[inline]
fn is_access_token_active(record: &BlindAccessTokenRecord) -> bool {
    !record.revoked
}

// ==================== Operation-Bound Admission Payload Digests ====================

pub(crate) fn blind_op_digest_drop_put(envelope_digest: ContentHash) -> [u8; 32] {
    domain_separated_hash(PURPOSE_BLIND_OP_DROP_PUT, &[envelope_digest.as_bytes()])
}

pub(crate) fn blind_op_digest_subscribe(subscriptions: &[BlindMailboxSubAuth]) -> [u8; 32] {
    let mut enc = Encoder::default();
    enc.array(subscriptions.len() as u64);
    for sub in subscriptions {
        sub.encode(&mut enc);
    }
    let raw = enc.into_bytes();
    domain_separated_hash(PURPOSE_BLIND_OP_SUBSCRIBE, &[&raw])
}

pub(crate) fn blind_op_digest_chunk_put(worm_digest: ContentHash) -> [u8; 32] {
    domain_separated_hash(PURPOSE_BLIND_OP_CHUNK_PUT, &[worm_digest.as_bytes()])
}

pub(crate) fn blind_op_digest_chunk_get(blind_chunk_key: BlindChunkKey) -> [u8; 32] {
    domain_separated_hash(PURPOSE_BLIND_OP_CHUNK_GET, &[blind_chunk_key.as_bytes()])
}

// ==================== Self-Certifying BlindChunk Key & Outer Envelope ====================

/// Self-certifying 32-byte outer lookup key for a blind-hosted encrypted file chunk:
/// `BLAKE3("spacekernel/blind-chunk-key/v1" || write_vk)`.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct BlindChunkKey([u8; 32]);

impl BlindChunkKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn to_dht_node_id(self) -> DhtNodeId {
        DhtNodeId::from_bytes(self.0)
    }
}

impl fmt::Debug for BlindChunkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BlindChunkKey({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl WireValue for BlindChunkKey {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

/// Derives the self-certifying [`BlindChunkKey`] directly from `write_vk`.
pub fn derive_blind_chunk_key(write_vk: Ed25519PublicKey) -> BlindChunkKey {
    BlindChunkKey::from_bytes(domain_separated_hash(
        PURPOSE_BLIND_CHUNK_KEY,
        &[write_vk.as_bytes()],
    ))
}

/// Derives the unique substrate `RetentionPin` ID for a stored `BlindChunk`.
pub fn derive_blind_chunk_pin_id(blind_chunk_key: BlindChunkKey) -> RecordId {
    RecordId::from_bytes(domain_separated_hash(
        PURPOSE_BLIND_CHUNK_PIN_ID,
        &[blind_chunk_key.as_bytes()],
    ))
}

/// Deterministically derived outer blind encryption and write-capability keys for one
/// `(PhaseSecret, BlobChunkId)` pair.
#[derive(Clone)]
pub struct BlindChunkKeys {
    pub blind_chunk_key: BlindChunkKey,
    pub write_vk: Ed25519PublicKey,
    pub write_sk: SigningKeyPair,
    pub aead_key: SymmetricKey,
    pub nonce: ObjectNonce,
}

impl fmt::Debug for BlindChunkKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindChunkKeys")
            .field("blind_chunk_key", &self.blind_chunk_key)
            .field("write_vk", &self.write_vk)
            .finish()
    }
}

/// Deterministically derives `(blind_chunk_key, write_vk, write_sk, aead_key, nonce)` from
/// `(phase_secret, chunk_id)` with domain-separated BLAKE3 tags.
pub fn derive_blind_chunk_keys(
    phase_secret: &PhaseSecret,
    chunk_id: BlobChunkId,
) -> BlindChunkKeys {
    let write_seed = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_CHUNK_WRITE,
        &[phase_secret.expose_secret(), chunk_id.as_bytes()],
    ));
    let write_sk = SigningKeyPair::from_seed(*write_seed);
    let write_vk = write_sk.verifying_key();
    let blind_chunk_key = derive_blind_chunk_key(write_vk);
    let aead_key_raw = Zeroizing::new(domain_separated_hash(
        PURPOSE_BLIND_CHUNK_AEAD,
        &[phase_secret.expose_secret(), chunk_id.as_bytes()],
    ));
    let aead_key = SymmetricKey::from_bytes(*aead_key_raw);
    let nonce_hash = domain_separated_hash(
        PURPOSE_BLIND_CHUNK_NONCE,
        &[
            blind_chunk_key.as_bytes(),
            write_vk.as_bytes(),
            chunk_id.as_bytes(),
        ],
    );
    let mut nonce_raw = [0u8; 24];
    nonce_raw.copy_from_slice(&nonce_hash[..24]);
    let nonce = ObjectNonce::from_bytes(nonce_raw);
    BlindChunkKeys {
        blind_chunk_key,
        write_vk,
        write_sk,
        aead_key,
        nonce,
    }
}

/// Computes the endpoint-bound dynamic PoW hash for a `BlindChunk` write.
pub fn compute_blind_chunk_pow_hash(
    blind_chunk_key: BlindChunkKey,
    write_vk: Ed25519PublicKey,
    uploader_endpoint: EndpointId,
    pow_nonce: u64,
) -> [u8; 32] {
    domain_separated_hash(
        PURPOSE_BLIND_CHUNK_POW,
        &[
            blind_chunk_key.as_bytes(),
            write_vk.as_bytes(),
            uploader_endpoint.as_bytes(),
            &pow_nonce.to_be_bytes(),
        ],
    )
}

/// Verifies that `compute_blind_chunk_pow_hash` has at least `min_bits` leading zero bits.
pub fn verify_blind_chunk_pow(
    blind_chunk_key: BlindChunkKey,
    write_vk: Ed25519PublicKey,
    uploader_endpoint: EndpointId,
    pow_nonce: u64,
    min_bits: u8,
) -> bool {
    if min_bits == 0 {
        return true;
    }
    let hash =
        compute_blind_chunk_pow_hash(blind_chunk_key, write_vk, uploader_endpoint, pow_nonce);
    has_leading_zero_bits(&hash, min_bits)
}

/// Solves a deterministic endpoint-bound PoW nonce up to `MAX_CLIENT_BLIND_POW_BITS`.
/// Returns `None` if `min_bits > MAX_CLIENT_BLIND_POW_BITS` to prevent CPU DoS.
pub fn solve_blind_chunk_pow(
    blind_chunk_key: BlindChunkKey,
    write_vk: Ed25519PublicKey,
    uploader_endpoint: EndpointId,
    min_bits: u8,
) -> Option<u64> {
    if min_bits == 0 {
        return Some(0);
    }
    if min_bits > MAX_CLIENT_BLIND_POW_BITS {
        return None;
    }
    let mut nonce = 0u64;
    loop {
        if verify_blind_chunk_pow(
            blind_chunk_key,
            write_vk,
            uploader_endpoint,
            nonce,
            min_bits,
        ) {
            return Some(nonce);
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Self-certifying WORM outer blind-encrypted file chunk envelope stored verbatim by custodians.
///
/// Custodians verify ONLY:
/// 1. `derive_blind_chunk_key(write_vk) == blind_chunk_key`
/// 2. `sig` under `write_vk` over `(SchemaVersion, blind_chunk_key, write_vk, BLAKE3(ciphertext))`
/// 3. Dynamic endpoint-bound PoW on `pow_nonce` for unauthenticated public writes
/// 4. WORM immutability (`worm_digest` matches any existing non-expired entry for `blind_chunk_key`)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindChunkEnvelopeV1 {
    pub blind_chunk_key: BlindChunkKey,
    pub write_vk: Ed25519PublicKey,
    pub pow_nonce: u64,
    pub ciphertext: Vec<u8>,
    pub sig: Ed25519Signature,
}

impl BlindChunkEnvelopeV1 {
    fn aead_aad(blind_chunk_key: BlindChunkKey, write_vk: Ed25519PublicKey) -> [u8; 32] {
        domain_separated_hash(
            PURPOSE_BLIND_CHUNK_AAD,
            &[blind_chunk_key.as_bytes(), write_vk.as_bytes()],
        )
    }

    fn signable_bytes(
        blind_chunk_key: BlindChunkKey,
        write_vk: Ed25519PublicKey,
        ciphertext: &[u8],
    ) -> Vec<u8> {
        let ct_hash = derive_content_hash(ciphertext);
        let mut enc = Encoder::with_capacity(128);
        enc.array(4);
        SchemaVersion.encode(&mut enc);
        blind_chunk_key.encode(&mut enc);
        write_vk.encode(&mut enc);
        ct_hash.encode(&mut enc);
        enc.into_bytes()
    }

    /// Canonical WORM digest independent of `pow_nonce` so exact-match retries from any endpoint
    /// are idempotent while any payload modification for the same `blind_chunk_key` is rejected.
    pub fn worm_digest(&self) -> ContentHash {
        let ct_hash = derive_content_hash(&self.ciphertext);
        ContentHash::from_bytes(domain_separated_hash(
            PURPOSE_BLIND_CHUNK_WORM_DIGEST,
            &[
                self.blind_chunk_key.as_bytes(),
                self.write_vk.as_bytes(),
                ct_hash.as_bytes(),
                self.sig.as_bytes(),
            ],
        ))
    }

    /// Returns a canonical storage copy with `pow_nonce` cleared (preserving full signature
    /// validity while avoiding storage duplication or leaking the uploader's PoW nonce).
    pub fn strip_pow_nonce_for_storage(&self) -> Self {
        Self {
            blind_chunk_key: self.blind_chunk_key,
            write_vk: self.write_vk,
            pow_nonce: 0,
            ciphertext: self.ciphertext.clone(),
            sig: self.sig,
        }
    }

    /// Seals raw canonical `CipherObjectV1` bytes inside an outer XChaCha20-Poly1305 AEAD layer
    /// and signs with `keys.write_sk`.
    pub fn seal(
        keys: &BlindChunkKeys,
        raw_cipher_object: &[u8],
        pow_nonce: u64,
    ) -> Result<Self, CoreError> {
        let aad = Self::aead_aad(keys.blind_chunk_key, keys.write_vk);
        let ciphertext =
            aead_encrypt_detached(&keys.aead_key, keys.nonce, &aad, raw_cipher_object)?;
        let msg = Self::signable_bytes(keys.blind_chunk_key, keys.write_vk, &ciphertext);
        let sig = keys.write_sk.sign(PURPOSE_BLIND_CHUNK_SIG, &msg);
        Ok(Self {
            blind_chunk_key: keys.blind_chunk_key,
            write_vk: keys.write_vk,
            pow_nonce,
            ciphertext,
            sig,
        })
    }

    /// Custodian-side zero-knowledge verification: checks key self-certification, ciphertext
    /// bounds, and Ed25519 write signature.
    pub fn verify_self_certifying(&self) -> bool {
        if self.ciphertext.len() < AEAD_TAG_BYTES
            || self.ciphertext.len() > MAX_BLIND_CHUNK_CIPHERTEXT_BYTES
        {
            return false;
        }
        if derive_blind_chunk_key(self.write_vk) != self.blind_chunk_key {
            return false;
        }
        let msg = Self::signable_bytes(self.blind_chunk_key, self.write_vk, &self.ciphertext);
        verify_ed25519(&self.write_vk, PURPOSE_BLIND_CHUNK_SIG, &msg, &self.sig).is_ok()
    }

    /// Verifies signature and decrypts the outer blind AEAD layer back to raw `CipherObjectV1` bytes.
    pub fn open(&self, keys: &BlindChunkKeys) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.blind_chunk_key != keys.blind_chunk_key || self.write_vk != keys.write_vk {
            return Err(CoreError::InvalidSignature);
        }
        if !self.verify_self_certifying() {
            return Err(CoreError::InvalidSignature);
        }
        let aad = Self::aead_aad(self.blind_chunk_key, self.write_vk);
        aead_decrypt_detached(&keys.aead_key, keys.nonce, &self.ciphertext, &aad)
    }

    /// Opens the outer blind envelope and validates that the inner bytes decode to a canonical
    /// `CipherObjectV1` matching both `expected_chunk_id` and `expected_domain`.
    pub fn open_and_verify_cipher_object(
        &self,
        keys: &BlindChunkKeys,
        expected_domain: AccessDomainId,
        expected_chunk_id: BlobChunkId,
    ) -> Result<Bytes, CoreError> {
        let plain = self.open(keys)?;
        let obj = CipherObjectV1::from_canonical_bytes(&plain)
            .map_err(|_| CoreError::AeadDecryptFailed)?;
        if obj.id() != expected_chunk_id || obj.header().domain_id() != expected_domain {
            return Err(CoreError::AeadDecryptFailed);
        }
        Ok(Bytes::from(plain.to_vec()))
    }
}

impl WireValue for BlindChunkEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.blind_chunk_key.encode(encoder);
        self.write_vk.encode(encoder);
        encoder.unsigned(self.pow_nonce);
        encoder.bytes(&self.ciphertext);
        self.sig.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let blind_chunk_key = BlindChunkKey::decode(decoder)?;
        let write_vk = Ed25519PublicKey::decode(decoder)?;
        let pow_nonce = decoder.unsigned()?;
        let ciphertext = decoder.bounded_bytes(MAX_BLIND_CHUNK_CIPHERTEXT_BYTES)?;
        if ciphertext.len() < AEAD_TAG_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        let sig = Ed25519Signature::decode(decoder)?;
        Ok(Self {
            blind_chunk_key,
            write_vk,
            pow_nonce,
            ciphertext,
            sig,
        })
    }
}

// ==================== Attribution, Stored Metadata & Sealed Token Store ====================

/// Authoritative ownership attribution recorded alongside every hosted `BlindChunk`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BlindChunkOwner {
    AccountDevice,
    AccessToken([u8; 16]),
    Public {
        source_endpoint: EndpointId,
        source_subnet: Option<CanonicalSubnetPrefix>,
    },
}

fn encode_optional_subnet(encoder: &mut Encoder, subnet: Option<CanonicalSubnetPrefix>) {
    match subnet {
        None => {
            encoder.array(1);
            encoder.unsigned(0);
        }
        Some(CanonicalSubnetPrefix::Ipv4Slash24(prefix)) => {
            encoder.array(2);
            encoder.unsigned(1);
            encoder.bytes(&prefix);
        }
        Some(CanonicalSubnetPrefix::Ipv6Slash48(prefix)) => {
            encoder.array(2);
            encoder.unsigned(2);
            encoder.bytes(&prefix);
        }
    }
}

fn decode_optional_subnet(
    decoder: &mut Decoder<'_>,
) -> Result<Option<CanonicalSubnetPrefix>, DecodeError> {
    let len = decoder.bounded_array_len_max(2)?;
    let tag = decoder.unsigned()?;
    match (tag, len) {
        (0, 1) => Ok(None),
        (1, 2) => {
            let p: [u8; 3] = decoder.fixed_bytes()?;
            let probe = IpAddr::V4(std::net::Ipv4Addr::new(p[0], p[1], p[2], 1));
            match CanonicalSubnetPrefix::from_ip(probe) {
                Some(CanonicalSubnetPrefix::Ipv4Slash24(valid)) if valid == p => {
                    Ok(Some(CanonicalSubnetPrefix::Ipv4Slash24(valid)))
                }
                _ => Err(DecodeError::InvalidValue),
            }
        }
        (2, 2) => {
            let p: [u8; 6] = decoder.fixed_bytes()?;
            let mut full = [0u8; 16];
            full[..6].copy_from_slice(&p);
            full[15] = 1;
            let probe = IpAddr::V6(std::net::Ipv6Addr::from(full));
            match CanonicalSubnetPrefix::from_ip(probe) {
                Some(CanonicalSubnetPrefix::Ipv6Slash48(valid)) if valid == p => {
                    Ok(Some(CanonicalSubnetPrefix::Ipv6Slash48(valid)))
                }
                _ => Err(DecodeError::InvalidValue),
            }
        }
        _ => Err(DecodeError::InvalidValue),
    }
}

impl WireValue for BlindChunkOwner {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::AccountDevice => {
                encoder.array(1);
                encoder.unsigned(0);
            }
            Self::AccessToken(token_id) => {
                encoder.array(2);
                encoder.unsigned(1);
                encoder.bytes(token_id);
            }
            Self::Public {
                source_endpoint,
                source_subnet,
            } => {
                encoder.array(3);
                encoder.unsigned(2);
                source_endpoint.encode(encoder);
                encode_optional_subnet(encoder, *source_subnet);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(3)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 1) => Ok(Self::AccountDevice),
            (1, 2) => Ok(Self::AccessToken(decoder.fixed_bytes()?)),
            (2, 3) => Ok(Self::Public {
                source_endpoint: EndpointId::decode(decoder)?,
                source_subnet: decode_optional_subnet(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Persisted `FabricBucket::BlindChunks` metadata row (Schema v1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindChunkStoredMeta {
    pub blind_chunk_key: BlindChunkKey,
    pub pin_id: RecordId,
    pub storage_chunk_id: BlobChunkId,
    pub worm_digest: ContentHash,
    pub byte_len: u64,
    pub owner: BlindChunkOwner,
}

impl WireValue for BlindChunkStoredMeta {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.blind_chunk_key.encode(encoder);
        self.pin_id.encode(encoder);
        self.storage_chunk_id.encode(encoder);
        self.worm_digest.encode(encoder);
        encoder.unsigned(self.byte_len);
        self.owner.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let blind_chunk_key = BlindChunkKey::decode(decoder)?;
        let pin_id = RecordId::decode(decoder)?;
        let storage_chunk_id = BlobChunkId::decode(decoder)?;
        let worm_digest = ContentHash::decode(decoder)?;
        let byte_len = decoder.unsigned()?;
        if byte_len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let owner = BlindChunkOwner::decode(decoder)?;
        Ok(Self {
            blind_chunk_key,
            pin_id,
            storage_chunk_id,
            worm_digest,
            byte_len,
            owner,
        })
    }
}

/// Least-privilege capability scope bound to an issued whitelist Access Token.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum BlindAccessTokenScope {
    /// Full blind custodian access (`Put`, `ChunkPut`, `ChunkGet`, `Subscribe`, and `PushAgent`).
    #[default]
    FullCustodian = 0,
    /// Read-only blind mailbox subscription access (`Subscribe` only; rejected on writes and chunk ops).
    SubscribeOnly = 1,
    /// Push Agent service access (`PushAgent` services only; rejected on custodian ops).
    PushAgent = 2,
}

impl BlindAccessTokenScope {
    /// Returns `true` iff a token issued with `self` satisfies `required`.
    pub const fn allows(self, required: Self) -> bool {
        match required {
            Self::FullCustodian => matches!(self, Self::FullCustodian),
            Self::SubscribeOnly => matches!(self, Self::FullCustodian | Self::SubscribeOnly),
            Self::PushAgent => matches!(self, Self::FullCustodian | Self::PushAgent),
        }
    }
}

impl WireValue for BlindAccessTokenScope {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::FullCustodian),
            1 => Ok(Self::SubscribeOnly),
            2 => Ok(Self::PushAgent),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Sealed local record for one issued whitelist Access Token.
#[derive(Clone, Eq, PartialEq)]
pub struct BlindAccessTokenRecord {
    pub token_id: [u8; 16],
    pub token_secret: Zeroizing<[u8; 32]>,
    pub label: String,
    pub quota_bytes: Option<u64>,
    pub scope: BlindAccessTokenScope,
    pub revoked: bool,
    pub created_at_ms: u64,
}

impl fmt::Debug for BlindAccessTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindAccessTokenRecord")
            .field("token_id", &self.token_id)
            .field("token_secret", &"[REDACTED]")
            .field("label", &self.label)
            .field("quota_bytes", &self.quota_bytes)
            .field("scope", &self.scope)
            .field("revoked", &self.revoked)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Public metadata & live storage usage snapshot for an issued Access Token (zero secrets).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindAccessTokenInfo {
    pub token_id: [u8; 16],
    pub label: String,
    pub quota_bytes: Option<u64>,
    pub scope: BlindAccessTokenScope,
    pub used_bytes: u64,
    pub revoked: bool,
    pub created_at_ms: u64,
}

/// Result returned when issuing a new Access Token (carries copyable `blind://v1/...` URI).
#[derive(Clone, Eq, PartialEq)]
pub struct IssuedBlindAccessToken {
    pub info: BlindAccessTokenInfo,
    pub token: BlindAccessTokenPair,
    pub connection_uri: String,
}

impl IssuedBlindAccessToken {
    pub const fn scope(&self) -> BlindAccessTokenScope {
        self.info.scope
    }
}

impl fmt::Debug for IssuedBlindAccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedBlindAccessToken")
            .field("info", &self.info)
            .field("token", &self.token)
            .field("connection_uri", &"[REDACTED]")
            .finish()
    }
}

fn encode_sealed_access_tokens(
    tokens: &BTreeMap<[u8; 16], BlindAccessTokenRecord>,
) -> Zeroizing<Vec<u8>> {
    let mut enc = Encoder::default();
    enc.array(2);
    SchemaVersion.encode(&mut enc);
    enc.array(tokens.len() as u64);
    for rec in tokens.values() {
        enc.array(7);
        enc.bytes(&rec.token_id);
        enc.bytes(rec.token_secret.as_slice());
        enc.text(&rec.label);
        match rec.quota_bytes {
            None => enc.null(),
            Some(q) => enc.unsigned(q),
        }
        rec.scope.encode(&mut enc);
        enc.boolean(rec.revoked);
        enc.unsigned(rec.created_at_ms);
    }
    Zeroizing::new(enc.into_bytes())
}

fn decode_sealed_access_tokens(
    raw: &[u8],
) -> Result<BTreeMap<[u8; 16], BlindAccessTokenRecord>, HalError> {
    let mut dec = Decoder::new(raw);
    let top_len = dec.bounded_array_len_max(16).map_err(|e| {
        HalError::Corrupt(format!("corrupt sealed blind token store header: {e:?}"))
    })?;
    let found_version = dec.unsigned().map_err(|e| {
        HalError::Corrupt(format!("corrupt sealed blind token store version: {e:?}"))
    })?;
    match evaluate_numeric_storage_gate(Some(found_version), false, STORAGE_VERSION_V1)
        .map_err(|err| storage_gate_error_to_hal("blind access token store", err))?
    {
        StorageGateAction::Ready => {}
        StorageGateAction::Bootstrap(_) | StorageGateAction::Upgrade { .. } => {
            return Err(HalError::Corrupt(
                "unexpected storage gate transition for blind access token store".into(),
            ));
        }
    }
    if top_len != 2 {
        return Err(HalError::Corrupt(format!(
            "corrupt sealed blind token store arity {top_len}"
        )));
    }
    let count = dec
        .bounded_array_len_max(MAX_BLIND_ACCESS_TOKENS)
        .map_err(|e| HalError::Corrupt(format!("corrupt sealed blind token count: {e:?}")))?;
    let mut out = BTreeMap::new();
    let mut prev_id: Option<[u8; 16]> = None;
    for _ in 0..count {
        dec.array(7)
            .map_err(|e| HalError::Corrupt(format!("corrupt sealed blind token row: {e:?}")))?;
        let token_id: [u8; 16] = dec
            .fixed_bytes()
            .map_err(|e| HalError::Corrupt(format!("corrupt sealed blind token id: {e:?}")))?;
        if prev_id.is_some_and(|prev| token_id <= prev) {
            return Err(HalError::Corrupt(
                "non-canonical ordering in sealed blind token store".into(),
            ));
        }
        prev_id = Some(token_id);
        let token_secret =
            Zeroizing::new(dec.fixed_bytes().map_err(|e| {
                HalError::Corrupt(format!("corrupt sealed blind token secret: {e:?}"))
            })?);
        let label = dec
            .text(MAX_BLIND_TOKEN_LABEL_BYTES)
            .map_err(|e| HalError::Corrupt(format!("corrupt sealed blind token label: {e:?}")))?;
        if !is_valid_token_label(&label) {
            return Err(HalError::Corrupt(
                "invalid label in sealed blind token store".into(),
            ));
        }
        let quota_bytes = if raw
            .get(raw.len().saturating_sub(dec.remaining_len()))
            .copied()
            == Some(0xf6)
        {
            if dec
                .optional_text(0)
                .map_err(|e| HalError::Corrupt(format!("corrupt sealed blind token quota: {e:?}")))?
                .is_some()
            {
                return Err(HalError::Corrupt(
                    "corrupt non-null sealed blind token quota".into(),
                ));
            }
            None
        } else {
            Some(dec.unsigned().map_err(|e| {
                HalError::Corrupt(format!("corrupt sealed blind token quota: {e:?}"))
            })?)
        };
        let scope = BlindAccessTokenScope::decode(&mut dec)
            .map_err(|e| HalError::Corrupt(format!("corrupt sealed blind token scope: {e:?}")))?;
        let revoked = dec
            .boolean()
            .map_err(|e| HalError::Corrupt(format!("corrupt sealed blind token revoked: {e:?}")))?;
        let created_at_ms = dec.unsigned().map_err(|e| {
            HalError::Corrupt(format!("corrupt sealed blind token created_at_ms: {e:?}"))
        })?;
        out.insert(
            token_id,
            BlindAccessTokenRecord {
                token_id,
                token_secret,
                label,
                quota_bytes,
                scope,
                revoked,
                created_at_ms,
            },
        );
    }
    dec.finish().map_err(|e| {
        HalError::Corrupt(format!("trailing bytes in sealed blind token store: {e:?}"))
    })?;
    Ok(out)
}

// ==================== Adaptive Dynamic PoW Controller ====================

/// Deterministic sliding-window adaptive PoW controller driven strictly by `EnvPort::monotonic_ms()`.
/// Keeps normal light usage at `base_bits` (`12`) while escalating smoothly (`+2` bits per tier)
/// under single-source bursts, subnet bursts, relay aggregate surges, or global eviction churn.
#[derive(Clone, Debug, Default)]
pub struct AdaptivePowController {
    per_endpoint: BTreeMap<EndpointId, VecDeque<u64>>,
    per_subnet: BTreeMap<CanonicalSubnetPrefix, VecDeque<u64>>,
    relay_writes: VecDeque<u64>,
    global_evictions: VecDeque<u64>,
}

impl AdaptivePowController {
    fn prune_queue(q: &mut VecDeque<u64>, now_mono_ms: u64) {
        while q
            .front()
            .is_some_and(|&ts| now_mono_ms.saturating_sub(ts) >= ADAPTIVE_POW_WINDOW_MS)
        {
            let _ = q.pop_front();
        }
    }

    fn push_bounded(q: &mut VecDeque<u64>, now_mono_ms: u64) {
        Self::prune_queue(q, now_mono_ms);
        while q.len() >= MAX_ADAPTIVE_POW_HISTORY_PER_KEY {
            let _ = q.pop_front();
        }
        q.push_back(now_mono_ms);
    }

    fn count_recent(q: &VecDeque<u64>, now_mono_ms: u64) -> usize {
        q.iter()
            .filter(|&&ts| now_mono_ms.saturating_sub(ts) < ADAPTIVE_POW_WINDOW_MS)
            .count()
    }

    fn tier_bonus(count: usize, threshold: usize) -> u8 {
        if count < threshold {
            return 0;
        }
        let ratio = count / threshold;
        let mut steps = 0u8;
        let mut limit = 1usize;
        while ratio >= limit && steps < 6 {
            steps = steps.saturating_add(1);
            limit = limit.saturating_mul(2);
        }
        steps.saturating_mul(2)
    }

    /// Computes required PoW leading-zero bits in `base_bits..=max_bits.max(base_bits)`.
    pub fn required_difficulty_bits(
        &self,
        now_mono_ms: u64,
        source_endpoint: EndpointId,
        source_subnet: Option<CanonicalSubnetPrefix>,
        base_bits: u8,
        max_bits: u8,
    ) -> u8 {
        if base_bits == 0 && max_bits == 0 {
            return 0;
        }
        let ceiling = max_bits.max(base_bits);
        let ep_count = self
            .per_endpoint
            .get(&source_endpoint)
            .map_or(0, |q| Self::count_recent(q, now_mono_ms));
        let ep_bonus = Self::tier_bonus(ep_count, 8);

        let group_bonus = match source_subnet {
            Some(subnet) => {
                let subnet_count = self
                    .per_subnet
                    .get(&subnet)
                    .map_or(0, |q| Self::count_recent(q, now_mono_ms));
                Self::tier_bonus(subnet_count, 16)
            }
            None => {
                let relay_count = Self::count_recent(&self.relay_writes, now_mono_ms);
                Self::tier_bonus(relay_count, 16)
            }
        };

        let churn_count = Self::count_recent(&self.global_evictions, now_mono_ms);
        let churn_bonus = Self::tier_bonus(churn_count, 4);

        let total_bonus = ep_bonus.max(group_bonus).max(churn_bonus);
        base_bits.saturating_add(total_bonus).min(ceiling)
    }

    /// Records one admitted public write and any resulting evictions at `now_mono_ms`.
    pub fn record_public_write(
        &mut self,
        now_mono_ms: u64,
        source_endpoint: EndpointId,
        source_subnet: Option<CanonicalSubnetPrefix>,
        eviction_count: usize,
    ) {
        if !self.per_endpoint.contains_key(&source_endpoint)
            && self.per_endpoint.len() >= MAX_ADAPTIVE_POW_TRACKED_SOURCES
        {
            self.per_endpoint.retain(|_, q| {
                Self::prune_queue(q, now_mono_ms);
                !q.is_empty()
            });
            if self.per_endpoint.len() >= MAX_ADAPTIVE_POW_TRACKED_SOURCES
                && let Some(oldest) = self
                    .per_endpoint
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(0))
                    .map(|(&ep, _)| ep)
            {
                self.per_endpoint.remove(&oldest);
            }
        }
        Self::push_bounded(
            self.per_endpoint.entry(source_endpoint).or_default(),
            now_mono_ms,
        );

        match source_subnet {
            Some(subnet) => {
                if !self.per_subnet.contains_key(&subnet)
                    && self.per_subnet.len() >= MAX_ADAPTIVE_POW_TRACKED_SOURCES
                {
                    self.per_subnet.retain(|_, q| {
                        Self::prune_queue(q, now_mono_ms);
                        !q.is_empty()
                    });
                    if self.per_subnet.len() >= MAX_ADAPTIVE_POW_TRACKED_SOURCES
                        && let Some(oldest) = self
                            .per_subnet
                            .iter()
                            .min_by_key(|(_, q)| q.back().copied().unwrap_or(0))
                            .map(|(&s, _)| s)
                    {
                        self.per_subnet.remove(&oldest);
                    }
                }
                Self::push_bounded(self.per_subnet.entry(subnet).or_default(), now_mono_ms);
            }
            None => {
                Self::push_bounded(&mut self.relay_writes, now_mono_ms);
            }
        }

        for _ in 0..eviction_count.min(MAX_ADAPTIVE_POW_HISTORY_PER_KEY) {
            Self::push_bounded(&mut self.global_evictions, now_mono_ms);
        }
    }
}

// ==================== Physical Pool 2: BlindChunkStore ====================

#[derive(Clone, Debug)]
pub(crate) struct BlindChunkEntry {
    pub meta: BlindChunkStoredMeta,
    pub lru_tick: u64,
    pub deadline_mono_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedBlindCaller {
    Public {
        source_endpoint: EndpointId,
        source_subnet: Option<CanonicalSubnetPrefix>,
    },
    AccountDevice(DeviceRef),
    AccessToken {
        token_id: [u8; 16],
        quota_bytes: Option<u64>,
        scope: BlindAccessTokenScope,
    },
}

impl VerifiedBlindCaller {
    pub const fn to_owner(self) -> BlindChunkOwner {
        match self {
            Self::Public {
                source_endpoint,
                source_subnet,
            } => BlindChunkOwner::Public {
                source_endpoint,
                source_subnet,
            },
            Self::AccountDevice(_) => BlindChunkOwner::AccountDevice,
            Self::AccessToken { token_id, .. } => BlindChunkOwner::AccessToken(token_id),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlindAdmissionError {
    Unauthorized,
}

pub(crate) type BlindChunkEvictionList = Vec<(BlindChunkKey, RecordId)>;

/// Isolated physical Pool 2 store for outer blind-encrypted file chunks with 3-tier fair-share
/// bucketing, strict self-eviction isolation, and WORM immutability.
#[derive(Default)]
pub(crate) struct BlindChunkStore {
    pub quota: BlindChunkQuotaPolicy,
    pub chunks: BTreeMap<BlindChunkKey, BlindChunkEntry>,
    pub total_bytes: u64,
    pub lru_clock: u64,
    pub expiry_index: BTreeMap<(u64, BlindChunkKey), RecordId>,
    pub account_bytes: u64,
    pub token_bytes: BTreeMap<[u8; 16], u64>,
    pub public_endpoint_bytes: BTreeMap<EndpointId, u64>,
    pub public_subnet_bytes: BTreeMap<CanonicalSubnetPrefix, u64>,
    pub public_relay_bytes: u64,
    pub public_total_bytes: u64,
    pub public_all_lru: BTreeSet<(u64, BlindChunkKey)>,
    pub public_endpoint_lru: BTreeMap<EndpointId, BTreeSet<(u64, BlindChunkKey)>>,
    pub public_subnet_lru: BTreeMap<CanonicalSubnetPrefix, BTreeSet<(u64, BlindChunkKey)>>,
    pub public_relay_lru: BTreeSet<(u64, BlindChunkKey)>,
    pub token_lru: BTreeMap<[u8; 16], BTreeSet<(u64, BlindChunkKey)>>,
    pub account_lru: BTreeSet<(u64, BlindChunkKey)>,
    pub adaptive_pow: AdaptivePowController,
}

impl BlindChunkStore {
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    pub fn token_used_bytes(&self, token_id: [u8; 16]) -> u64 {
        self.token_bytes.get(&token_id).copied().unwrap_or(0)
    }

    pub fn clear(&mut self) {
        self.chunks.clear();
        self.total_bytes = 0;
        self.lru_clock = 0;
        self.expiry_index.clear();
        self.account_bytes = 0;
        self.token_bytes.clear();
        self.public_endpoint_bytes.clear();
        self.public_subnet_bytes.clear();
        self.public_relay_bytes = 0;
        self.public_total_bytes = 0;
        self.public_all_lru.clear();
        self.public_endpoint_lru.clear();
        self.public_subnet_lru.clear();
        self.public_relay_lru.clear();
        self.token_lru.clear();
        self.account_lru.clear();
    }

    pub fn insert(&mut self, meta: BlindChunkStoredMeta, deadline_mono_ms: u64) {
        let key = meta.blind_chunk_key;
        if self.chunks.contains_key(&key) {
            let _ = self.remove(key);
        }
        self.lru_clock = self.lru_clock.saturating_add(1);
        let tick = self.lru_clock;
        let len = meta.byte_len;
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.expiry_index
            .insert((deadline_mono_ms, key), meta.pin_id);

        match meta.owner {
            BlindChunkOwner::AccountDevice => {
                self.account_bytes = self.account_bytes.saturating_add(len);
                self.account_lru.insert((tick, key));
            }
            BlindChunkOwner::AccessToken(token_id) => {
                let b = self.token_bytes.entry(token_id).or_insert(0);
                *b = b.saturating_add(len);
                self.token_lru
                    .entry(token_id)
                    .or_default()
                    .insert((tick, key));
            }
            BlindChunkOwner::Public {
                source_endpoint,
                source_subnet,
            } => {
                self.public_total_bytes = self.public_total_bytes.saturating_add(len);
                self.public_all_lru.insert((tick, key));
                let ep_b = self
                    .public_endpoint_bytes
                    .entry(source_endpoint)
                    .or_insert(0);
                *ep_b = ep_b.saturating_add(len);
                self.public_endpoint_lru
                    .entry(source_endpoint)
                    .or_default()
                    .insert((tick, key));
                match source_subnet {
                    Some(subnet) => {
                        let sn_b = self.public_subnet_bytes.entry(subnet).or_insert(0);
                        *sn_b = sn_b.saturating_add(len);
                        self.public_subnet_lru
                            .entry(subnet)
                            .or_default()
                            .insert((tick, key));
                    }
                    None => {
                        self.public_relay_bytes = self.public_relay_bytes.saturating_add(len);
                        self.public_relay_lru.insert((tick, key));
                    }
                }
            }
        }

        self.chunks.insert(
            key,
            BlindChunkEntry {
                meta,
                lru_tick: tick,
                deadline_mono_ms,
            },
        );
    }

    pub fn remove(&mut self, key: BlindChunkKey) -> Option<BlindChunkStoredMeta> {
        let entry = self.chunks.remove(&key)?;
        let len = entry.meta.byte_len;
        let tick = entry.lru_tick;
        self.total_bytes = self.total_bytes.saturating_sub(len);
        self.expiry_index.remove(&(entry.deadline_mono_ms, key));

        match entry.meta.owner {
            BlindChunkOwner::AccountDevice => {
                self.account_bytes = self.account_bytes.saturating_sub(len);
                self.account_lru.remove(&(tick, key));
            }
            BlindChunkOwner::AccessToken(token_id) => {
                if let Some(b) = self.token_bytes.get_mut(&token_id) {
                    *b = b.saturating_sub(len);
                    if *b == 0 {
                        self.token_bytes.remove(&token_id);
                    }
                }
                if let Some(set) = self.token_lru.get_mut(&token_id) {
                    set.remove(&(tick, key));
                    if set.is_empty() {
                        self.token_lru.remove(&token_id);
                    }
                }
            }
            BlindChunkOwner::Public {
                source_endpoint,
                source_subnet,
            } => {
                self.public_total_bytes = self.public_total_bytes.saturating_sub(len);
                self.public_all_lru.remove(&(tick, key));
                if let Some(b) = self.public_endpoint_bytes.get_mut(&source_endpoint) {
                    *b = b.saturating_sub(len);
                    if *b == 0 {
                        self.public_endpoint_bytes.remove(&source_endpoint);
                    }
                }
                if let Some(set) = self.public_endpoint_lru.get_mut(&source_endpoint) {
                    set.remove(&(tick, key));
                    if set.is_empty() {
                        self.public_endpoint_lru.remove(&source_endpoint);
                    }
                }
                match source_subnet {
                    Some(subnet) => {
                        if let Some(b) = self.public_subnet_bytes.get_mut(&subnet) {
                            *b = b.saturating_sub(len);
                            if *b == 0 {
                                self.public_subnet_bytes.remove(&subnet);
                            }
                        }
                        if let Some(set) = self.public_subnet_lru.get_mut(&subnet) {
                            set.remove(&(tick, key));
                            if set.is_empty() {
                                self.public_subnet_lru.remove(&subnet);
                            }
                        }
                    }
                    None => {
                        self.public_relay_bytes = self.public_relay_bytes.saturating_sub(len);
                        self.public_relay_lru.remove(&(tick, key));
                    }
                }
            }
        }
        Some(entry.meta)
    }

    pub fn touch(&mut self, key: BlindChunkKey) {
        let Some(entry) = self.chunks.get_mut(&key) else {
            return;
        };
        let old_tick = entry.lru_tick;
        self.lru_clock = self.lru_clock.saturating_add(1);
        let new_tick = self.lru_clock;
        entry.lru_tick = new_tick;
        let owner = entry.meta.owner;

        match owner {
            BlindChunkOwner::AccountDevice => {
                self.account_lru.remove(&(old_tick, key));
                self.account_lru.insert((new_tick, key));
            }
            BlindChunkOwner::AccessToken(token_id) => {
                if let Some(set) = self.token_lru.get_mut(&token_id) {
                    set.remove(&(old_tick, key));
                    set.insert((new_tick, key));
                }
            }
            BlindChunkOwner::Public {
                source_endpoint,
                source_subnet,
            } => {
                self.public_all_lru.remove(&(old_tick, key));
                self.public_all_lru.insert((new_tick, key));
                if let Some(set) = self.public_endpoint_lru.get_mut(&source_endpoint) {
                    set.remove(&(old_tick, key));
                    set.insert((new_tick, key));
                }
                match source_subnet {
                    Some(subnet) => {
                        if let Some(set) = self.public_subnet_lru.get_mut(&subnet) {
                            set.remove(&(old_tick, key));
                            set.insert((new_tick, key));
                        }
                    }
                    None => {
                        self.public_relay_lru.remove(&(old_tick, key));
                        self.public_relay_lru.insert((new_tick, key));
                    }
                }
            }
        }
    }

    pub fn update_expiry(&mut self, key: BlindChunkKey, new_deadline_mono_ms: u64) {
        let Some(entry) = self.chunks.get_mut(&key) else {
            return;
        };
        let old_deadline = entry.deadline_mono_ms;
        let pin_id = entry.meta.pin_id;
        entry.deadline_mono_ms = new_deadline_mono_ms;
        self.expiry_index.remove(&(old_deadline, key));
        self.expiry_index
            .insert((new_deadline_mono_ms, key), pin_id);
    }

    pub fn collect_expired(
        &self,
        now_mono: u64,
        node: &LocalNode,
    ) -> Result<BlindChunkEvictionList, NodeError> {
        let upper = (now_mono, BlindChunkKey::from_bytes([0xFF; 32]));
        let mut expired = Vec::new();
        for (&(_deadline, key), &pin_id) in self.expiry_index.range(..=upper) {
            if !node.is_retention_pin_active(pin_id)? {
                expired.push((key, pin_id));
            }
        }
        Ok(expired)
    }

    /// Plans 3-tier fair-share self-evictions and global public LRU evictions for admitting one
    /// new chunk of `incoming_len` bytes by `caller`.
    ///
    /// Isolation guarantees:
    /// - Overflowing a public endpoint, subnet, or relay bucket self-evicts ONLY within that
    ///   exact bucket (never displacing honest users).
    /// - Global pool pressure evicts oldest public LRU / revoked-token chunks first; public
    ///   callers NEVER evict `AccountDevice` or active `AccessToken` chunks, and active tokens
    ///   NEVER evict `AccountDevice` or other active tokens' chunks.
    pub fn plan_chunk_evictions(
        &self,
        caller: VerifiedBlindCaller,
        incoming_len: u64,
        available_disk: Option<u64>,
        revoked_tokens: &BTreeSet<[u8; 16]>,
    ) -> Option<BlindChunkEvictionList> {
        let limits = self.quota.effective_limits(available_disk);
        if limits.total_bytes == 0 || incoming_len > limits.total_bytes {
            return None;
        }

        struct EvictionSim {
            sim_total: u64,
            sim_count: usize,
            evicted_keys: BTreeSet<BlindChunkKey>,
            evictions: BlindChunkEvictionList,
            caller_ep: Option<EndpointId>,
            caller_subnet: Option<CanonicalSubnetPrefix>,
            sim_ep_bytes: u64,
            sim_subnet_bytes: u64,
            sim_relay_bytes: u64,
            caller_token: Option<[u8; 16]>,
            sim_token_bytes: u64,
        }

        impl EvictionSim {
            fn stage_evict(&mut self, store: &BlindChunkStore, key: BlindChunkKey) -> bool {
                if !self.evicted_keys.insert(key) {
                    return false;
                }
                let Some(entry) = store.chunks.get(&key) else {
                    return false;
                };
                let len = entry.meta.byte_len;
                self.evictions.push((key, entry.meta.pin_id));
                self.sim_total = self.sim_total.saturating_sub(len);
                self.sim_count = self.sim_count.saturating_sub(1);
                match entry.meta.owner {
                    BlindChunkOwner::Public {
                        source_endpoint,
                        source_subnet,
                    } => {
                        if self.caller_ep == Some(source_endpoint) {
                            self.sim_ep_bytes = self.sim_ep_bytes.saturating_sub(len);
                        }
                        if self.caller_subnet.is_some() && self.caller_subnet == source_subnet {
                            self.sim_subnet_bytes = self.sim_subnet_bytes.saturating_sub(len);
                        }
                        if source_subnet.is_none() {
                            self.sim_relay_bytes = self.sim_relay_bytes.saturating_sub(len);
                        }
                    }
                    BlindChunkOwner::AccessToken(tid) => {
                        if self.caller_token == Some(tid) {
                            self.sim_token_bytes = self.sim_token_bytes.saturating_sub(len);
                        }
                    }
                    BlindChunkOwner::AccountDevice => {}
                }
                true
            }
        }

        // Track simulated usage deltas only for the caller's relevant buckets (O(1) memory).
        let (
            caller_ep,
            caller_subnet,
            sim_ep_bytes,
            sim_subnet_bytes,
            sim_relay_bytes,
            caller_token,
            sim_token_bytes,
        ) = match caller {
            VerifiedBlindCaller::Public {
                source_endpoint,
                source_subnet,
            } => (
                Some(source_endpoint),
                source_subnet,
                self.public_endpoint_bytes
                    .get(&source_endpoint)
                    .copied()
                    .unwrap_or(0),
                source_subnet.map_or(0, |s| {
                    self.public_subnet_bytes.get(&s).copied().unwrap_or(0)
                }),
                self.public_relay_bytes,
                None,
                0u64,
            ),
            VerifiedBlindCaller::AccessToken { token_id, .. } => (
                None,
                None,
                0,
                0,
                self.public_relay_bytes,
                Some(token_id),
                self.token_bytes.get(&token_id).copied().unwrap_or(0),
            ),
            VerifiedBlindCaller::AccountDevice(_) => {
                (None, None, 0, 0, self.public_relay_bytes, None, 0)
            }
        };

        let mut sim = EvictionSim {
            sim_total: self.total_bytes,
            sim_count: self.chunks.len(),
            evicted_keys: BTreeSet::new(),
            evictions: Vec::new(),
            caller_ep,
            caller_subnet,
            sim_ep_bytes,
            sim_subnet_bytes,
            sim_relay_bytes,
            caller_token,
            sim_token_bytes,
        };

        // 1. Per-caller / per-subnet / per-relay fair-share bucket self-eviction.
        match caller {
            VerifiedBlindCaller::Public {
                source_endpoint,
                source_subnet,
            } => {
                let enforce_public_fair_share = true;
                if enforce_public_fair_share {
                    if incoming_len > limits.per_source_bytes {
                        return None;
                    }
                    if source_subnet.is_some() && incoming_len > limits.per_subnet_bytes {
                        return None;
                    }
                    if source_subnet.is_none() && incoming_len > limits.relay_aggregate_bytes {
                        return None;
                    }

                    // 1a. Per-endpoint self-eviction (strictly within `source_endpoint`).
                    while sim
                        .sim_ep_bytes
                        .checked_add(incoming_len)
                        .is_none_or(|sum| sum > limits.per_source_bytes)
                    {
                        let victim = self
                            .public_endpoint_lru
                            .get(&source_endpoint)?
                            .iter()
                            .find(|(_, k)| !sim.evicted_keys.contains(k))
                            .map(|(_, k)| *k)?;
                        sim.stage_evict(self, victim);
                    }

                    // 1b. Per-subnet OR relay-only aggregate self-eviction.
                    match source_subnet {
                        Some(subnet) => {
                            while sim
                                .sim_subnet_bytes
                                .checked_add(incoming_len)
                                .is_none_or(|sum| sum > limits.per_subnet_bytes)
                            {
                                let victim = self
                                    .public_subnet_lru
                                    .get(&subnet)?
                                    .iter()
                                    .find(|(_, k)| !sim.evicted_keys.contains(k))
                                    .map(|(_, k)| *k)?;
                                sim.stage_evict(self, victim);
                            }
                        }
                        None => {
                            while sim
                                .sim_relay_bytes
                                .checked_add(incoming_len)
                                .is_none_or(|sum| sum > limits.relay_aggregate_bytes)
                            {
                                let victim = self
                                    .public_relay_lru
                                    .iter()
                                    .find(|(_, k)| !sim.evicted_keys.contains(k))
                                    .map(|(_, k)| *k)?;
                                sim.stage_evict(self, victim);
                            }
                        }
                    }
                }
            }
            VerifiedBlindCaller::AccessToken {
                token_id,
                quota_bytes,
                ..
            } => {
                let eff_token_cap = match quota_bytes {
                    Some(q) => q.min(limits.total_bytes),
                    None => limits.total_bytes,
                };
                if incoming_len > eff_token_cap {
                    return None;
                }
                while sim
                    .sim_token_bytes
                    .checked_add(incoming_len)
                    .is_none_or(|sum| sum > eff_token_cap)
                {
                    let victim = self
                        .token_lru
                        .get(&token_id)?
                        .iter()
                        .find(|(_, k)| !sim.evicted_keys.contains(k))
                        .map(|(_, k)| *k)?;
                    sim.stage_evict(self, victim);
                }
            }
            VerifiedBlindCaller::AccountDevice(_) => {}
        }

        // 2. Global pool limit enforcement (strict tier priority).
        while sim
            .sim_total
            .checked_add(incoming_len)
            .is_none_or(|sum| sum > limits.total_bytes)
            || sim.sim_count >= MAX_BLIND_CHUNKS_TOTAL
        {
            // Priority A: Evict oldest public LRU chunk (never harms AccountDevice or active tokens).
            if let Some(victim) = self
                .public_all_lru
                .iter()
                .find(|(_, k)| !sim.evicted_keys.contains(k))
                .map(|(_, k)| *k)
            {
                sim.stage_evict(self, victim);
                continue;
            }
            // Priority B: Evict oldest chunk belonging to any REVOKED Access Token.
            if let Some(victim) = self.oldest_revoked_token_chunk(revoked_tokens, &sim.evicted_keys)
            {
                sim.stage_evict(self, victim);
                continue;
            }
            // Priority C: Caller-specific fallback when no public/revoked chunks remain.
            match caller {
                VerifiedBlindCaller::Public { .. } => {
                    // Public strangers MUST NEVER evict AccountDevice or active AccessToken chunks.
                    return None;
                }
                VerifiedBlindCaller::AccessToken { token_id, .. } => {
                    // Active token may only self-evict its own oldest chunks (never AccountDevice or other tokens).
                    let victim = self
                        .token_lru
                        .get(&token_id)?
                        .iter()
                        .find(|(_, k)| !sim.evicted_keys.contains(k))
                        .map(|(_, k)| *k)?;
                    sim.stage_evict(self, victim);
                }
                VerifiedBlindCaller::AccountDevice(_) => {
                    // Account owner's own devices may evict own oldest chunks first, then active tokens if needed.
                    if let Some(victim) = self
                        .account_lru
                        .iter()
                        .find(|(_, k)| !sim.evicted_keys.contains(k))
                        .map(|(_, k)| *k)
                    {
                        sim.stage_evict(self, victim);
                        continue;
                    }
                    let victim = self.oldest_any_token_chunk(&sim.evicted_keys)?;
                    sim.stage_evict(self, victim);
                }
            }
        }

        Some(sim.evictions)
    }

    fn oldest_revoked_token_chunk(
        &self,
        revoked_tokens: &BTreeSet<[u8; 16]>,
        evicted_keys: &BTreeSet<BlindChunkKey>,
    ) -> Option<BlindChunkKey> {
        let mut best: Option<(u64, BlindChunkKey)> = None;
        for tid in revoked_tokens {
            if let Some(set) = self.token_lru.get(tid)
                && let Some(&(tick, key)) = set.iter().find(|(_, k)| !evicted_keys.contains(k))
                && best.is_none_or(|(best_tick, _)| tick < best_tick)
            {
                best = Some((tick, key));
            }
        }
        best.map(|(_, k)| k)
    }

    fn oldest_any_token_chunk(
        &self,
        evicted_keys: &BTreeSet<BlindChunkKey>,
    ) -> Option<BlindChunkKey> {
        let mut best: Option<(u64, BlindChunkKey)> = None;
        for set in self.token_lru.values() {
            if let Some(&(tick, key)) = set.iter().find(|(_, k)| !evicted_keys.contains(k))
                && best.is_none_or(|(best_tick, _)| tick < best_tick)
            {
                best = Some((tick, key));
            }
        }
        best.map(|(_, k)| k)
    }
}

pub(crate) fn expired_blind_chunk_delete_ops(
    items: &[(BlindChunkKey, RecordId)],
) -> Vec<FabricKvOp> {
    items
        .iter()
        .map(|&(key, _)| FabricKvOp::Delete {
            bucket: FabricBucket::BlindChunks as u8,
            key: key.as_bytes().to_vec(),
        })
        .collect()
}

/// Client outcome for a single `BlindChunk` upload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlindChunkPutDecision {
    Accepted { ttl_ms: NonZeroU64 },
    Draining,
    QuotaExceeded,
    AlreadyExists,
    Unauthorized,
    Rejected,
}

async fn solve_blind_chunk_pow_async(
    blind_chunk_key: BlindChunkKey,
    write_vk: Ed25519PublicKey,
    uploader_endpoint: EndpointId,
    min_bits: u8,
) -> Option<u64> {
    #[cfg(not(target_arch = "wasm32"))]
    if min_bits >= SPAWN_BLOCKING_POW_MIN_BITS {
        return tokio::task::spawn_blocking(move || {
            solve_blind_chunk_pow(blind_chunk_key, write_vk, uploader_endpoint, min_bits)
        })
        .await
        .ok()
        .flatten();
    }
    solve_blind_chunk_pow(blind_chunk_key, write_vk, uploader_endpoint, min_bits)
}

// ==================== FabricNode Runtime Integration ====================

impl FabricNode {
    /// Recovers persisted `FabricBucket::BlindChunks` metadata rows and sealed Access Tokens on boot.
    pub(crate) async fn boot_blind_chunks_and_tokens(&self) -> Result<(), FabricError> {
        let kv = self.node.fabric_kv();
        let boot_mono = self.node.env().monotonic_ms();

        let mut loaded_chunks: Vec<(BlindChunkStoredMeta, u64)> = Vec::new();
        let mut expired_boot_chunks: Vec<(BlindChunkKey, RecordId)> = Vec::new();
        let mut cursor = None;
        loop {
            let (entries, next_cursor) = kv
                .scan_prefix(
                    FabricBucket::BlindChunks as u8,
                    Vec::new(),
                    cursor,
                    SCAN_PAGE_LIMIT,
                )
                .await?
                .into_parts();
            for (k, val) in entries {
                if k.len() != 32 {
                    return Err(FabricError::Node(NodeError::Hal(HalError::Corrupt(
                        format!("corrupt BlindChunks key length {} during boot", k.len()),
                    ))));
                }
                let meta = BlindChunkStoredMeta::from_canonical_bytes(&val).map_err(|e| {
                    FabricError::Node(NodeError::Hal(HalError::Corrupt(format!(
                        "corrupt BlindChunks row during boot: {e:?}"
                    ))))
                })?;
                if meta.blind_chunk_key.as_bytes() != k.as_slice() {
                    return Err(FabricError::Node(NodeError::Hal(HalError::Corrupt(
                        "mismatched BlindChunks key and metadata during boot".into(),
                    ))));
                }
                if meta.pin_id != derive_blind_chunk_pin_id(meta.blind_chunk_key) {
                    return Err(FabricError::Node(NodeError::Hal(HalError::Corrupt(
                        "mismatched BlindChunks pin_id during boot".into(),
                    ))));
                }
                let rem = self.node.retention_pin_remaining_ms(meta.pin_id)?;
                if rem == 0 {
                    expired_boot_chunks.push((meta.blind_chunk_key, meta.pin_id));
                } else {
                    loaded_chunks.push((meta, boot_mono.saturating_add(rem)));
                }
            }
            match next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }

        if !expired_boot_chunks.is_empty() {
            let del_ops = expired_blind_chunk_delete_ops(&expired_boot_chunks);
            let pin_ids: Vec<RecordId> = expired_boot_chunks.iter().map(|&(_, pid)| pid).collect();
            let _ = self
                .node
                .release_expired_retention_pins(&pin_ids, del_ops)
                .await?;
        }

        {
            let mut st = self.lock_drop()?;
            if let Some(custodian) = st.custodian.as_mut() {
                custodian.chunk_store.clear();
                for (meta, deadline_mono_ms) in loaded_chunks {
                    custodian.chunk_store.insert(meta, deadline_mono_ms);
                }
            }
        }

        self.hydrate_blind_access_tokens().await?;
        Ok(())
    }

    /// Hydrates sealed Access Tokens from `NS_SEALED_LOCAL_KV`. No-op while locked.
    pub(crate) async fn hydrate_blind_access_tokens(&self) -> Result<(), FabricError> {
        if !self.is_local_device_unlocked_and_active() {
            return Ok(());
        }
        let start_gen = *self.session_shutdown_tx.borrow();
        if self.drop.lock().is_ok_and(|st| st.access_tokens_hydrated) {
            return Ok(());
        }
        let raw_opt = match self
            .node
            .get_sealed_local_kv(SEALED_KEY_BLIND_ACCESS_TOKENS)
            .await
        {
            Ok(opt) => opt,
            Err(NodeError::Locked) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let restored = match raw_opt {
            Some(raw) => decode_sealed_access_tokens(&raw).map_err(NodeError::Hal)?,
            None => BTreeMap::new(),
        };
        let mut st = self.lock_drop()?;
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            return Ok(());
        }
        if !st.access_tokens_hydrated {
            st.access_tokens = restored;
            st.access_tokens_hydrated = true;
        }
        Ok(())
    }

    async fn persist_blind_access_tokens(
        &self,
        tokens: &BTreeMap<[u8; 16], BlindAccessTokenRecord>,
    ) -> Result<(), FabricError> {
        let encoded = encode_sealed_access_tokens(tokens);
        self.node
            .put_sealed_local_kv(SEALED_KEY_BLIND_ACCESS_TOKENS, &encoded)
            .await?;
        Ok(())
    }

    /// Issues a new whitelist Access Token with [`BlindAccessTokenScope::FullCustodian`] stored in
    /// AEAD-sealed local KV and returns its metadata together with a copyable `blind://v1/...` URI.
    pub async fn create_blind_access_token(
        &self,
        label: String,
        quota_bytes: Option<u64>,
    ) -> Result<IssuedBlindAccessToken, FabricError> {
        self.create_scoped_blind_access_token(
            label,
            quota_bytes,
            BlindAccessTokenScope::FullCustodian,
        )
        .await
    }

    /// Issues a new least-privilege scoped whitelist Access Token stored in AEAD-sealed local KV.
    pub async fn create_scoped_blind_access_token(
        &self,
        label: String,
        quota_bytes: Option<u64>,
        scope: BlindAccessTokenScope,
    ) -> Result<IssuedBlindAccessToken, FabricError> {
        if !is_valid_token_label(&label) {
            return Err(KernelError::Decode(DecodeError::InvalidValue).into());
        }
        let _ = self.node.local_device()?;
        let start_gen = *self.session_shutdown_tx.borrow();
        let _token_gate = self.blind_token_gate.lock().await;
        self.hydrate_blind_access_tokens().await?;
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            return Err(NodeError::Locked.into());
        }

        let mut token_id = [0u8; 16];
        let mut token_secret = Zeroizing::new([0u8; 32]);
        self.node.env().fill_random(&mut token_id);
        self.node.env().fill_random(&mut *token_secret);
        let created_at_ms = self.node.env().wall_clock_ms();

        let mut next_tokens = {
            let st = self.lock_drop()?;
            if st.access_tokens.len() >= MAX_BLIND_ACCESS_TOKENS {
                return Err(KernelError::QuotaExceeded.into());
            }
            st.access_tokens.clone()
        };
        while next_tokens.contains_key(&token_id) {
            self.node.env().fill_random(&mut token_id);
        }

        let record = BlindAccessTokenRecord {
            token_id,
            token_secret: token_secret.clone(),
            label: label.clone(),
            quota_bytes,
            scope,
            revoked: false,
            created_at_ms,
        };
        next_tokens.insert(token_id, record);

        // Persist-Before-Commit: write sealed local KV BEFORE updating in-memory table!
        self.persist_blind_access_tokens(&next_tokens).await?;
        {
            let mut st = self.lock_drop()?;
            if !self.is_local_device_unlocked_and_active()
                || *self.session_shutdown_tx.borrow() != start_gen
            {
                return Err(NodeError::Locked.into());
            }
            st.access_tokens = next_tokens;
            st.access_tokens_hydrated = true;
        }

        let token = BlindAccessTokenPair {
            token_id,
            token_secret,
        };
        let addrs = crate::ceremonies::sanitize_ceremony_addrs(self.node.raw_net().local_addrs());
        let cfg = DedicatedBlindNodeConfig {
            endpoint: self.endpoint_id(),
            addrs,
            token: Some(token.clone()),
            label: Some(label.clone()),
        };
        let connection_uri = cfg.to_connection_uri();
        let info = BlindAccessTokenInfo {
            token_id,
            label,
            quota_bytes,
            scope,
            used_bytes: 0,
            revoked: false,
            created_at_ms,
        };
        Ok(IssuedBlindAccessToken {
            info,
            token,
            connection_uri,
        })
    }

    /// Lists all issued whitelist Access Tokens alongside live `used_bytes` from Pool 2.
    pub async fn list_blind_access_tokens(&self) -> Result<Vec<BlindAccessTokenInfo>, FabricError> {
        let _ = self.node.local_device()?;
        self.hydrate_blind_access_tokens().await?;
        let st = self.lock_drop()?;
        let mut out: Vec<BlindAccessTokenInfo> = st
            .access_tokens
            .values()
            .map(|rec| {
                let used_bytes = st
                    .custodian
                    .as_ref()
                    .map_or(0, |c| c.chunk_store.token_used_bytes(rec.token_id));
                BlindAccessTokenInfo {
                    token_id: rec.token_id,
                    label: rec.label.clone(),
                    quota_bytes: rec.quota_bytes,
                    scope: rec.scope,
                    used_bytes,
                    revoked: rec.revoked,
                    created_at_ms: rec.created_at_ms,
                }
            })
            .collect();
        out.sort_by_key(|t| (t.created_at_ms, t.token_id));
        Ok(out)
    }

    /// Revokes an Access Token permanently, persists the sealed store, and immediately blocks
    /// subsequent requests and live subscriptions using that token.
    pub async fn revoke_blind_access_token(&self, token_id: [u8; 16]) -> Result<bool, FabricError> {
        let _ = self.node.local_device()?;
        let start_gen = *self.session_shutdown_tx.borrow();
        let _token_gate = self.blind_token_gate.lock().await;
        self.hydrate_blind_access_tokens().await?;
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            return Err(NodeError::Locked.into());
        }

        let mut next_tokens = {
            let st = self.lock_drop()?;
            if !st.access_tokens.contains_key(&token_id) {
                return Ok(false);
            }
            st.access_tokens.clone()
        };
        if let Some(rec) = next_tokens.get_mut(&token_id) {
            rec.revoked = true;
        }
        self.persist_blind_access_tokens(&next_tokens).await?;
        {
            let mut st = self.lock_drop()?;
            if !self.is_local_device_unlocked_and_active()
                || *self.session_shutdown_tx.borrow() != start_gen
            {
                return Err(NodeError::Locked.into());
            }
            st.access_tokens = next_tokens;
            st.access_tokens_hydrated = true;
        }
        self.notify_blind_access_policy_changed();
        Ok(true)
    }

    /// Updates a whitelist Access Token's optional byte quota (`None` = up to total pool cap).
    pub async fn update_blind_access_token_quota(
        &self,
        token_id: [u8; 16],
        quota_bytes: Option<u64>,
    ) -> Result<bool, FabricError> {
        let _ = self.node.local_device()?;
        let start_gen = *self.session_shutdown_tx.borrow();
        let _token_gate = self.blind_token_gate.lock().await;
        self.hydrate_blind_access_tokens().await?;
        if !self.is_local_device_unlocked_and_active()
            || *self.session_shutdown_tx.borrow() != start_gen
        {
            return Err(NodeError::Locked.into());
        }

        let mut next_tokens = {
            let st = self.lock_drop()?;
            if !st.access_tokens.contains_key(&token_id) {
                return Ok(false);
            }
            st.access_tokens.clone()
        };
        if let Some(rec) = next_tokens.get_mut(&token_id) {
            rec.quota_bytes = quota_bytes;
        }
        self.persist_blind_access_tokens(&next_tokens).await?;
        {
            let mut st = self.lock_drop()?;
            if !self.is_local_device_unlocked_and_active()
                || *self.session_shutdown_tx.borrow() != start_gen
            {
                return Err(NodeError::Locked.into());
            }
            st.access_tokens = next_tokens;
            st.access_tokens_hydrated = true;
        }
        Ok(true)
    }

    pub(crate) fn notify_blind_access_policy_changed(&self) {
        self.blind_access_rev_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        self.notify_service_handlers_access_revoked();
    }

    /// Subscribes to live access-policy, token-revocation, and device-retirement notifications.
    pub fn subscribe_blind_access_rev(&self) -> tokio::sync::watch::Receiver<u64> {
        self.blind_access_rev_tx.subscribe()
    }

    // ==================== Admission Verification & Client Credentials ====================

    /// Verifies a caller's [`BlindAdmissionCredentialV1`] against an explicit caller-supplied
    /// [`BlindCustodianAccessPolicy`] and [`BlindAccessTokenScope`] (decoupled from the custodian's
    /// own policy so pluggable services like Blind Push Agents enforce independent policies).
    #[expect(
        clippy::too_many_arguments,
        reason = "policy-injected blind admission checks bind caller, target, digest, policy, and scope"
    )]
    pub fn verify_blind_admission_with_policy(
        &self,
        credential: &BlindAdmissionCredentialV1,
        caller_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        target_32b: [u8; 32],
        payload_digest_32b: [u8; 32],
        access_policy: BlindCustodianAccessPolicy,
        required_scope: BlindAccessTokenScope,
    ) -> Result<VerifiedBlindCaller, BlindAdmissionError> {
        if !self.is_local_device_unlocked_and_active() {
            return Err(BlindAdmissionError::Unauthorized);
        }
        match credential {
            BlindAdmissionCredentialV1::Public => {
                if access_policy == BlindCustodianAccessPolicy::WhitelistOnly {
                    return Err(BlindAdmissionError::Unauthorized);
                }
                let source_subnet = remote_ip.and_then(CanonicalSubnetPrefix::from_ip);
                Ok(VerifiedBlindCaller::Public {
                    source_endpoint: caller_endpoint,
                    source_subnet,
                })
            }
            BlindAdmissionCredentialV1::AccountDevice(proof) => {
                if self.node.local_user_opt() != Some(proof.user_id) {
                    return Err(BlindAdmissionError::Unauthorized);
                }
                if proof.device_ref.user != proof.user_id {
                    return Err(BlindAdmissionError::Unauthorized);
                }
                let active = self
                    .node
                    .is_device_active(proof.device_ref)
                    .unwrap_or(false);
                if !active {
                    return Err(BlindAdmissionError::Unauthorized);
                }
                if !proof.verify_signature(
                    self.endpoint_id(),
                    caller_endpoint,
                    target_32b,
                    payload_digest_32b,
                ) {
                    return Err(BlindAdmissionError::Unauthorized);
                }
                Ok(VerifiedBlindCaller::AccountDevice(proof.device_ref))
            }
            BlindAdmissionCredentialV1::AccessToken(proof) => {
                let record = self
                    .drop
                    .lock()
                    .ok()
                    .and_then(|st| st.access_tokens.get(&proof.token_id).cloned())
                    .ok_or(BlindAdmissionError::Unauthorized)?;
                if !is_access_token_active(&record) || !record.scope.allows(required_scope) {
                    return Err(BlindAdmissionError::Unauthorized);
                }
                let expected_tag = compute_blind_access_token_tag(
                    &record.token_secret,
                    self.endpoint_id(),
                    caller_endpoint,
                    target_32b,
                    payload_digest_32b,
                );
                if !ct_eq_32(&proof.auth_tag, &expected_tag) {
                    return Err(BlindAdmissionError::Unauthorized);
                }
                Ok(VerifiedBlindCaller::AccessToken {
                    token_id: record.token_id,
                    quota_bytes: record.quota_bytes,
                    scope: record.scope,
                })
            }
        }
    }

    /// Re-validates an already-admitted [`VerifiedBlindCaller`] against an explicit caller-supplied
    /// [`BlindCustodianAccessPolicy`] and [`BlindAccessTokenScope`] (e.g. after token revocation or
    /// device retirement).
    pub fn is_verified_blind_caller_authorized_with_policy(
        &self,
        caller: VerifiedBlindCaller,
        access_policy: BlindCustodianAccessPolicy,
        required_scope: BlindAccessTokenScope,
    ) -> bool {
        if !self.is_local_device_unlocked_and_active() {
            return false;
        }
        let Ok(st) = self.drop.lock() else {
            return false;
        };
        match caller {
            VerifiedBlindCaller::Public { .. } => {
                access_policy != BlindCustodianAccessPolicy::WhitelistOnly
            }
            VerifiedBlindCaller::AccountDevice(device_ref) => {
                self.node.local_user_opt() == Some(device_ref.user)
                    && self.node.is_device_active(device_ref).unwrap_or(false)
            }
            VerifiedBlindCaller::AccessToken { token_id, .. } => st
                .access_tokens
                .get(&token_id)
                .is_some_and(|rec| is_access_token_active(rec) && rec.scope.allows(required_scope)),
        }
    }

    /// Verifies a caller's [`BlindAdmissionCredentialV1`] against custodian access policy,
    /// same-account active device state, and sealed Access Token registry for `required_scope`.
    pub(crate) fn verify_blind_admission_for_scope(
        &self,
        credential: &BlindAdmissionCredentialV1,
        caller_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        target_32b: [u8; 32],
        payload_digest_32b: [u8; 32],
        required_scope: BlindAccessTokenScope,
    ) -> Result<VerifiedBlindCaller, BlindAdmissionError> {
        let access_policy = self.blind_custodian_access_policy();
        self.verify_blind_admission_with_policy(
            credential,
            caller_endpoint,
            remote_ip,
            target_32b,
            payload_digest_32b,
            access_policy,
            required_scope,
        )
    }

    /// Checks an already-admitted caller's live authorization under an already-held `drop` lock.
    pub(crate) fn is_blind_caller_authorized_locked(
        node: &LocalNode,
        st: &super::DropSubsystemState,
        caller: VerifiedBlindCaller,
        required_scope: BlindAccessTokenScope,
    ) -> bool {
        let access_policy = st
            .custodian
            .as_ref()
            .map_or(BlindCustodianAccessPolicy::Public, |c| c.access_policy);
        match caller {
            VerifiedBlindCaller::Public { .. } => {
                access_policy != BlindCustodianAccessPolicy::WhitelistOnly
            }
            VerifiedBlindCaller::AccountDevice(device_ref) => {
                node.local_user_opt() == Some(device_ref.user)
                    && node.is_device_active(device_ref).unwrap_or(false)
            }
            VerifiedBlindCaller::AccessToken { token_id, .. } => st
                .access_tokens
                .get(&token_id)
                .is_some_and(|rec| is_access_token_active(rec) && rec.scope.allows(required_scope)),
        }
    }

    /// Re-validates an already-admitted caller's live authorization and reloads live token quota.
    pub(crate) fn refresh_verified_blind_caller_for_scope(
        &self,
        caller: VerifiedBlindCaller,
        required_scope: BlindAccessTokenScope,
    ) -> Option<VerifiedBlindCaller> {
        let st = self.drop.lock().ok()?;
        let access_policy = st
            .custodian
            .as_ref()
            .map_or(BlindCustodianAccessPolicy::Public, |c| c.access_policy);
        match caller {
            VerifiedBlindCaller::Public { .. } => {
                (access_policy != BlindCustodianAccessPolicy::WhitelistOnly).then_some(caller)
            }
            VerifiedBlindCaller::AccountDevice(device_ref) => (self.node.local_user_opt()
                == Some(device_ref.user)
                && self.node.is_device_active(device_ref).unwrap_or(false))
            .then_some(caller),
            VerifiedBlindCaller::AccessToken { token_id, .. } => {
                let rec = st.access_tokens.get(&token_id)?;
                (is_access_token_active(rec) && rec.scope.allows(required_scope)).then_some(
                    VerifiedBlindCaller::AccessToken {
                        token_id,
                        quota_bytes: rec.quota_bytes,
                        scope: rec.scope,
                    },
                )
            }
        }
    }

    /// Re-validates an already-admitted live subscriber's authorization after access policy,
    /// token revocation, or device retirement events.
    pub(crate) fn is_blind_caller_still_authorized_for_scope(
        &self,
        caller: VerifiedBlindCaller,
        required_scope: BlindAccessTokenScope,
    ) -> bool {
        self.refresh_verified_blind_caller_for_scope(caller, required_scope)
            .is_some()
    }

    fn is_known_same_account_custodian(&self, custodian: EndpointId) -> bool {
        let Ok(local_dev) = self.node.local_device() else {
            return false;
        };
        let local_user = local_dev.user_id();
        if let Ok(devices) = self.node.user_devices(local_user)
            && devices.iter().any(|d| {
                d.endpoint == Some(custodian) && !matches!(d.status, UserDeviceStatus::Retired)
            })
        {
            return true;
        }
        self.state
            .lock()
            .ok()
            .and_then(|st| st.peer_caps.get(&custodian).copied())
            .is_some_and(|(dev_ref, _)| dev_ref.user == local_user)
    }

    /// Selects and constructs the appropriate [`BlindAdmissionCredentialV1`] for talking to
    /// `target`: `explicit_token` first, else configured dedicated `AccessToken`, else
    /// `AccountDevice` for verified same-account endpoints, else `Public` (never leaking local
    /// identity to third-party targets).
    pub fn build_blind_admission_credential_for_target(
        &self,
        target: EndpointId,
        target_32b: [u8; 32],
        payload_digest_32b: [u8; 32],
        explicit_token: Option<&BlindAccessTokenPair>,
    ) -> (BlindAdmissionCredentialV1, bool) {
        let caller_endpoint = self.endpoint_id();
        if let Some(token) = explicit_token {
            let proof = BlindAccessTokenProofV1::compute(
                token.token_id,
                &token.token_secret,
                target,
                caller_endpoint,
                target_32b,
                payload_digest_32b,
            );
            return (
                BlindAdmissionCredentialV1::AccessToken(Box::new(proof)),
                true,
            );
        }
        let dedicated_token = self.drop.lock().ok().and_then(|st| {
            st.client_routing
                .dedicated_nodes
                .iter()
                .find(|n| n.endpoint == target)
                .and_then(|n| n.token.clone())
        });
        if let Some(token) = dedicated_token {
            let proof = BlindAccessTokenProofV1::compute(
                token.token_id,
                &token.token_secret,
                target,
                caller_endpoint,
                target_32b,
                payload_digest_32b,
            );
            return (
                BlindAdmissionCredentialV1::AccessToken(Box::new(proof)),
                true,
            );
        }
        if self.is_known_same_account_custodian(target)
            && let Ok(local_dev) = self.node.local_device()
        {
            let proof = BlindAccountDeviceProofV1::sign(
                &local_dev,
                target,
                caller_endpoint,
                target_32b,
                payload_digest_32b,
            );
            return (
                BlindAdmissionCredentialV1::AccountDevice(Box::new(proof)),
                true,
            );
        }
        (BlindAdmissionCredentialV1::Public, false)
    }

    pub(crate) fn build_blind_admission_credential(
        &self,
        custodian: EndpointId,
        target_32b: [u8; 32],
        payload_digest_32b: [u8; 32],
    ) -> (BlindAdmissionCredentialV1, bool) {
        self.build_blind_admission_credential_for_target(
            custodian,
            target_32b,
            payload_digest_32b,
            None,
        )
    }

    pub(crate) fn has_privileged_credential_for(&self, custodian: EndpointId) -> bool {
        let has_token = self.drop.lock().ok().is_some_and(|st| {
            st.client_routing
                .dedicated_nodes
                .iter()
                .any(|n| n.endpoint == custodian && n.token.is_some())
        });
        has_token || self.is_known_same_account_custodian(custodian)
    }

    // ==================== Pool 2 Expiry Sweep & Inspection ====================

    /// Sweeps expired Pool 2 `BlindChunk` metadata rows and releases their substrate
    /// `RetentionPin`s atomically.
    pub async fn sweep_expired_blind_chunks(&self) -> Result<usize, FabricError> {
        let _chunk_gate = self.blind_chunk_write_gate.lock().await;
        self.sweep_expired_blind_chunks_locked().await
    }

    pub(crate) async fn sweep_expired_blind_chunks_locked(&self) -> Result<usize, FabricError> {
        let now_mono = self.node.env().monotonic_ms();
        let expired = {
            let st = self.lock_drop()?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(0);
            };
            custodian
                .chunk_store
                .collect_expired(now_mono, &self.node)?
        };
        if expired.is_empty() {
            return Ok(0);
        }
        let del_ops = expired_blind_chunk_delete_ops(&expired);
        let pin_ids: Vec<RecordId> = expired.iter().map(|&(_, pid)| pid).collect();
        let _ = self
            .node
            .release_expired_retention_pins(&pin_ids, del_ops)
            .await?;
        let count = expired.len();
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            for (key, _) in expired {
                let _ = custodian.chunk_store.remove(key);
            }
        }
        Ok(count)
    }

    pub fn custodian_blind_chunk_count(&self) -> usize {
        self.drop
            .lock()
            .map(|st| {
                st.custodian
                    .as_ref()
                    .map_or(0, |c| c.chunk_store.chunks.len())
            })
            .unwrap_or(0)
    }

    pub fn custodian_blind_chunk_bytes(&self) -> u64 {
        self.drop
            .lock()
            .map(|st| {
                st.custodian
                    .as_ref()
                    .map_or(0, |c| c.chunk_store.total_bytes)
            })
            .unwrap_or(0)
    }

    pub fn custodian_has_blind_chunk(&self, key: BlindChunkKey) -> bool {
        self.drop.lock().is_ok_and(|st| {
            st.custodian
                .as_ref()
                .is_some_and(|c| c.chunk_store.chunks.contains_key(&key))
        })
    }

    // ==================== Inbound ChunkPut & ChunkGet Handlers ====================

    pub(crate) async fn handle_blind_chunk_put_stream(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        stream: Box<dyn node_substrate::ByteStream>,
    ) -> Result<(), FabricError> {
        let Some(frame) = self.recv_frame_timed(stream.as_ref()).await? else {
            stream.close().await;
            return Ok(());
        };
        let resp = if frame.len() > MAX_BLIND_CHUNK_FRAME_BYTES {
            BlindChunkPutResp::Rejected
        } else {
            match BlindChunkPutReq::from_canonical_bytes(&frame) {
                Ok(req) => {
                    self.process_blind_chunk_put(peer_endpoint, remote_ip, req)
                        .await?
                }
                Err(_) => BlindChunkPutResp::Rejected,
            }
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort reply frame before closing BlindDrop ChunkPut stream"
        )]
        let _ = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(resp.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await;
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
        Ok(())
    }

    async fn process_blind_chunk_put(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        req: BlindChunkPutReq,
    ) -> Result<BlindChunkPutResp, FabricError> {
        if self.caps.storage_class == StorageClass::Ephemeral
            || !self.is_local_device_unlocked_and_active()
        {
            return Ok(BlindChunkPutResp::Rejected);
        }
        match self.blind_drop_custodian_mode() {
            BlindDropCustodianMode::Off => return Ok(BlindChunkPutResp::Rejected),
            BlindDropCustodianMode::Draining => return Ok(BlindChunkPutResp::Draining),
            BlindDropCustodianMode::Active => {}
        }

        let envelope = *req.envelope;
        if !envelope.verify_self_certifying() {
            return Ok(BlindChunkPutResp::Rejected);
        }

        let blind_chunk_key = envelope.blind_chunk_key;
        let incoming_worm_digest = envelope.worm_digest();
        let op_digest = blind_op_digest_chunk_put(incoming_worm_digest);
        let mut caller = match self.verify_blind_admission_for_scope(
            &req.credential,
            peer_endpoint,
            remote_ip,
            *blind_chunk_key.as_bytes(),
            op_digest,
            BlindAccessTokenScope::FullCustodian,
        ) {
            Ok(c) => c,
            Err(BlindAdmissionError::Unauthorized) => return Ok(BlindChunkPutResp::Unauthorized),
        };

        let stored_envelope = envelope.strip_pow_nonce_for_storage();
        let stored_bytes = Bytes::from(stored_envelope.to_canonical_bytes());
        let byte_len = stored_bytes.len() as u64;
        let pin_id = derive_blind_chunk_pin_id(blind_chunk_key);
        let storage_chunk_id =
            BlobChunkId::from_bytes(*derive_content_hash(&stored_bytes).as_bytes());

        let _chunk_gate = self.blind_chunk_write_gate.lock().await;
        let _ = self.sweep_expired_blind_chunks_locked().await?;

        if !self.is_local_device_unlocked_and_active() {
            return Ok(BlindChunkPutResp::Rejected);
        }
        let Some(refreshed) = self
            .refresh_verified_blind_caller_for_scope(caller, BlindAccessTokenScope::FullCustodian)
        else {
            return Ok(BlindChunkPutResp::Unauthorized);
        };
        caller = refreshed;

        let available_disk = self.node.available_storage_bytes().await;
        if !self.is_local_device_unlocked_and_active() {
            return Ok(BlindChunkPutResp::Rejected);
        }
        let Some(refreshed) = self
            .refresh_verified_blind_caller_for_scope(caller, BlindAccessTokenScope::FullCustodian)
        else {
            return Ok(BlindChunkPutResp::Unauthorized);
        };
        caller = refreshed;

        let now_mono = self.node.env().monotonic_ms();
        let (mode, existing_entry, required_pow_bits, effective_total_bytes, revoked_tokens) = {
            let st = self.lock_drop()?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(BlindChunkPutResp::Rejected);
            };
            let existing = custodian.chunk_store.chunks.get(&blind_chunk_key).cloned();
            let req_pow = match caller {
                VerifiedBlindCaller::Public {
                    source_endpoint,
                    source_subnet,
                } => custodian.chunk_store.adaptive_pow.required_difficulty_bits(
                    now_mono,
                    source_endpoint,
                    source_subnet,
                    custodian.chunk_store.quota.base_pow_difficulty_bits,
                    custodian.chunk_store.quota.max_pow_difficulty_bits,
                ),
                VerifiedBlindCaller::AccountDevice(_) | VerifiedBlindCaller::AccessToken { .. } => {
                    0
                }
            };
            let eff_total = custodian
                .chunk_store
                .quota
                .effective_limits(available_disk)
                .total_bytes;
            let revoked: BTreeSet<[u8; 16]> = st
                .access_tokens
                .values()
                .filter(|r| r.revoked)
                .map(|r| r.token_id)
                .collect();
            (custodian.mode, existing, req_pow, eff_total, revoked)
        };
        match mode {
            BlindDropCustodianMode::Off => return Ok(BlindChunkPutResp::Rejected),
            BlindDropCustodianMode::Draining => return Ok(BlindChunkPutResp::Draining),
            BlindDropCustodianMode::Active => {}
        }
        if effective_total_bytes == 0 {
            return Ok(BlindChunkPutResp::QuotaExceeded);
        }

        // Strict WORM immutability: existing non-expired key allows ONLY exact-match renewal!
        if let Some(existing) = existing_entry {
            if existing.meta.worm_digest != incoming_worm_digest {
                return Ok(BlindChunkPutResp::AlreadyExists);
            }
            if let VerifiedBlindCaller::Public {
                source_endpoint,
                source_subnet,
            } = caller
            {
                let existing_rem = self.node.retention_pin_remaining_ms(existing.meta.pin_id)?;
                if existing_rem >= req.ttl_ms.get()
                    && let Some(existing_ttl) = NonZeroU64::new(existing_rem)
                {
                    // Read-only idempotent short-circuit: existing pin already satisfies requested
                    // TTL, avoiding WAL write amplification and LRU churn without PoW.
                    return Ok(BlindChunkPutResp::Ok {
                        ttl_ms: existing_ttl,
                    });
                }
                if required_pow_bits > 0 {
                    let pow_valid = verify_blind_chunk_pow(
                        blind_chunk_key,
                        envelope.write_vk,
                        source_endpoint,
                        envelope.pow_nonce,
                        required_pow_bits,
                    );
                    if !pow_valid {
                        return Ok(BlindChunkPutResp::PowRequired {
                            min_difficulty_bits: required_pow_bits,
                        });
                    }
                }
                let receipt = match self
                    .node
                    .put_pinned_opaque_chunk(
                        stored_bytes,
                        pin_id,
                        req.ttl_ms.as_non_zero(),
                        Vec::new(),
                    )
                    .await
                {
                    Ok((_, r)) => r,
                    Err(NodeError::QuotaExceeded) => return Ok(BlindChunkPutResp::QuotaExceeded),
                    Err(err) => return Err(err.into()),
                };
                let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
                    return Ok(BlindChunkPutResp::Rejected);
                };
                let now_after = self.node.env().monotonic_ms();
                let renewed_deadline = now_after.saturating_add(receipt_ttl.get());
                if let Ok(mut st) = self.drop.lock()
                    && let Some(custodian) = st.custodian.as_mut()
                {
                    custodian
                        .chunk_store
                        .update_expiry(blind_chunk_key, renewed_deadline);
                    custodian.chunk_store.touch(blind_chunk_key);
                    custodian.chunk_store.adaptive_pow.record_public_write(
                        now_after,
                        source_endpoint,
                        source_subnet,
                        0,
                    );
                }
                return Ok(BlindChunkPutResp::Ok {
                    ttl_ms: receipt_ttl,
                });
            }
            let receipt = match self
                .node
                .put_pinned_opaque_chunk(stored_bytes, pin_id, req.ttl_ms.as_non_zero(), Vec::new())
                .await
            {
                Ok((_, r)) => r,
                Err(NodeError::QuotaExceeded) => return Ok(BlindChunkPutResp::QuotaExceeded),
                Err(err) => return Err(err.into()),
            };
            let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
                return Ok(BlindChunkPutResp::Rejected);
            };
            let renewed_deadline = self
                .node
                .env()
                .monotonic_ms()
                .saturating_add(receipt_ttl.get());
            if let Ok(mut st) = self.drop.lock()
                && let Some(custodian) = st.custodian.as_mut()
            {
                custodian
                    .chunk_store
                    .update_expiry(blind_chunk_key, renewed_deadline);
                custodian.chunk_store.touch(blind_chunk_key);
            }
            return Ok(BlindChunkPutResp::Ok {
                ttl_ms: receipt_ttl,
            });
        }

        // Adaptive dynamic PoW gate for unauthenticated public writes.
        if let VerifiedBlindCaller::Public {
            source_endpoint, ..
        } = caller
            && required_pow_bits > 0
            && !verify_blind_chunk_pow(
                blind_chunk_key,
                envelope.write_vk,
                source_endpoint,
                envelope.pow_nonce,
                required_pow_bits,
            )
        {
            return Ok(BlindChunkPutResp::PowRequired {
                min_difficulty_bits: required_pow_bits,
            });
        }

        // Plan fair-share self-evictions & tiered global LRU evictions.
        let evictions = {
            let st = self.lock_drop()?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(BlindChunkPutResp::Rejected);
            };
            match custodian.chunk_store.plan_chunk_evictions(
                caller,
                byte_len,
                available_disk,
                &revoked_tokens,
            ) {
                Some(ev) => ev,
                None => return Ok(BlindChunkPutResp::QuotaExceeded),
            }
        };
        let eviction_count = evictions.len();
        if !evictions.is_empty() {
            if !self.is_local_device_unlocked_and_active() {
                return Ok(BlindChunkPutResp::Rejected);
            }
            match self.blind_drop_custodian_mode() {
                BlindDropCustodianMode::Off => return Ok(BlindChunkPutResp::Rejected),
                BlindDropCustodianMode::Draining => return Ok(BlindChunkPutResp::Draining),
                BlindDropCustodianMode::Active => {}
            }
            if self
                .refresh_verified_blind_caller_for_scope(
                    caller,
                    BlindAccessTokenScope::FullCustodian,
                )
                .is_none()
            {
                return Ok(BlindChunkPutResp::Unauthorized);
            }
            let del_ops = expired_blind_chunk_delete_ops(&evictions);
            let pin_ids: Vec<RecordId> = evictions.iter().map(|&(_, pid)| pid).collect();
            let _ = self
                .node
                .release_retention_pins_with_ops(&pin_ids, del_ops)
                .await?;
            if let Ok(mut st) = self.drop.lock()
                && let Some(custodian) = st.custodian.as_mut()
            {
                for (ev_key, _) in evictions {
                    let _ = custodian.chunk_store.remove(ev_key);
                }
            }
            if !self.is_local_device_unlocked_and_active() {
                return Ok(BlindChunkPutResp::Rejected);
            }
            match self.blind_drop_custodian_mode() {
                BlindDropCustodianMode::Off => return Ok(BlindChunkPutResp::Rejected),
                BlindDropCustodianMode::Draining => return Ok(BlindChunkPutResp::Draining),
                BlindDropCustodianMode::Active => {}
            }
            if self
                .refresh_verified_blind_caller_for_scope(
                    caller,
                    BlindAccessTokenScope::FullCustodian,
                )
                .is_none()
            {
                return Ok(BlindChunkPutResp::Unauthorized);
            }
        }

        let meta = BlindChunkStoredMeta {
            blind_chunk_key,
            pin_id,
            storage_chunk_id,
            worm_digest: incoming_worm_digest,
            byte_len,
            owner: caller.to_owner(),
        };
        let fabric_ops = vec![FabricKvOp::Put {
            bucket: FabricBucket::BlindChunks as u8,
            key: blind_chunk_key.as_bytes().to_vec(),
            value: Bytes::from(meta.to_canonical_bytes()),
        }];
        let receipt = match self
            .node
            .put_pinned_opaque_chunk(stored_bytes, pin_id, req.ttl_ms.as_non_zero(), fabric_ops)
            .await
        {
            Ok((_, r)) => r,
            Err(NodeError::QuotaExceeded) => return Ok(BlindChunkPutResp::QuotaExceeded),
            Err(err) => return Err(err.into()),
        };
        let Some(receipt_ttl) = NonZeroU64::new(receipt.remaining_ttl_ms) else {
            return Ok(BlindChunkPutResp::Rejected);
        };
        let now_after = self.node.env().monotonic_ms();
        let deadline = now_after.saturating_add(receipt_ttl.get());
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.chunk_store.insert(meta, deadline);
            if let VerifiedBlindCaller::Public {
                source_endpoint,
                source_subnet,
            } = caller
            {
                custodian.chunk_store.adaptive_pow.record_public_write(
                    now_after,
                    source_endpoint,
                    source_subnet,
                    eviction_count,
                );
            }
        }
        Ok(BlindChunkPutResp::Ok {
            ttl_ms: receipt_ttl,
        })
    }

    pub(crate) async fn handle_blind_chunk_get_stream(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        stream: Box<dyn node_substrate::ByteStream>,
    ) -> Result<(), FabricError> {
        let Some(frame) = self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await?
        else {
            stream.close().await;
            return Ok(());
        };
        let resp = if frame.len() > MAX_BLIND_CHUNK_GET_REQ_BYTES {
            BlindChunkGetResp::Rejected
        } else {
            match BlindChunkGetReq::from_canonical_bytes(&frame) {
                Ok(req) => {
                    self.process_blind_chunk_get(peer_endpoint, remote_ip, req)
                        .await?
                }
                Err(_) => BlindChunkGetResp::Rejected,
            }
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort reply frame before closing BlindDrop ChunkGet stream"
        )]
        let _ = self
            .send_frame_timed(stream.as_ref(), Bytes::from(resp.to_canonical_bytes()))
            .await;
        self.drain_before_conn_close(stream.as_ref()).await;
        stream.close().await;
        Ok(())
    }

    async fn process_blind_chunk_get(
        &self,
        peer_endpoint: EndpointId,
        remote_ip: Option<IpAddr>,
        req: BlindChunkGetReq,
    ) -> Result<BlindChunkGetResp, FabricError> {
        if self.caps.storage_class == StorageClass::Ephemeral
            || !self.is_local_device_unlocked_and_active()
            || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
        {
            return Ok(BlindChunkGetResp::Rejected);
        }

        let op_digest = blind_op_digest_chunk_get(req.blind_chunk_key);
        let caller = match self.verify_blind_admission_for_scope(
            &req.credential,
            peer_endpoint,
            remote_ip,
            *req.blind_chunk_key.as_bytes(),
            op_digest,
            BlindAccessTokenScope::FullCustodian,
        ) {
            Ok(c) => c,
            Err(BlindAdmissionError::Unauthorized) => return Ok(BlindChunkGetResp::Unauthorized),
        };

        let meta = {
            let st = self.lock_drop()?;
            let Some(custodian) = st.custodian.as_ref() else {
                return Ok(BlindChunkGetResp::Rejected);
            };
            if custodian.mode == BlindDropCustodianMode::Off {
                return Ok(BlindChunkGetResp::Rejected);
            }
            custodian
                .chunk_store
                .chunks
                .get(&req.blind_chunk_key)
                .map(|e| e.meta.clone())
        };
        let Some(meta) = meta else {
            return Ok(BlindChunkGetResp::NotFound);
        };
        if !self.node.is_retention_pin_active(meta.pin_id)? {
            return Ok(BlindChunkGetResp::NotFound);
        }
        let Some(raw) = self.node.get_raw_blob_chunk(meta.storage_chunk_id).await? else {
            return Ok(BlindChunkGetResp::NotFound);
        };
        if !self.is_local_device_unlocked_and_active()
            || self.blind_drop_custodian_mode() == BlindDropCustodianMode::Off
        {
            return Ok(BlindChunkGetResp::Rejected);
        }
        if !self.is_blind_caller_still_authorized_for_scope(
            caller,
            BlindAccessTokenScope::FullCustodian,
        ) {
            return Ok(BlindChunkGetResp::Unauthorized);
        }
        let Ok(envelope) = BlindChunkEnvelopeV1::from_canonical_bytes(&raw) else {
            return Ok(BlindChunkGetResp::NotFound);
        };
        if let Ok(mut st) = self.drop.lock()
            && let Some(custodian) = st.custodian.as_mut()
        {
            custodian.chunk_store.touch(req.blind_chunk_key);
        }
        Ok(BlindChunkGetResp::Found(Box::new(envelope)))
    }

    // ==================== Outbound Client ChunkPut / ChunkGet ====================

    /// Uploads one already-sealed [`BlindChunkEnvelopeV1`] to `custodian`, returning both the
    /// decision and any custodian-demanded PoW difficulty (`PowRequired`).
    pub async fn blind_chunk_put_raw(
        &self,
        custodian: EndpointId,
        envelope: BlindChunkEnvelopeV1,
        ttl_ms: DropTtlMs,
    ) -> Result<(BlindChunkPutDecision, Option<u8>), FabricError> {
        let known_peer_meta = self
            .state
            .lock()
            .ok()
            .and_then(|st| st.peer_caps.get(&custodian).copied());
        if let Some((_, caps)) = known_peer_meta
            && caps.storage_class == StorageClass::Ephemeral
        {
            return Ok((BlindChunkPutDecision::Rejected, None));
        }

        let op_digest = blind_op_digest_chunk_put(envelope.worm_digest());
        let (credential, _) = self.build_blind_admission_credential(
            custodian,
            *envelope.blind_chunk_key.as_bytes(),
            op_digest,
        );
        let (conn, stream) = self
            .open_blind_drop_stream(custodian, BlindDropStreamKind::ChunkPut)
            .await?;
        let req = BlindChunkPutReq {
            envelope: Box::new(envelope),
            ttl_ms,
            credential,
        };
        if let Err(err) = self
            .send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let resp_bytes = match self
            .recv_frame_timed_ms(stream.as_ref(), PREAMBLE_TIMEOUT_MS)
            .await
        {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(FabricError::Transport(
                    "blind chunk put stream closed before reply".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        stream.close().await;
        conn.close().await;

        if resp_bytes.len() > MAX_BLIND_CHUNK_PUT_RESP_BYTES {
            return Err(KernelError::Decode(DecodeError::InvalidValue).into());
        }
        let resp =
            BlindChunkPutResp::from_canonical_bytes(&resp_bytes).map_err(KernelError::from)?;
        Ok(match resp {
            BlindChunkPutResp::Ok { ttl_ms } => (BlindChunkPutDecision::Accepted { ttl_ms }, None),
            BlindChunkPutResp::Draining => (BlindChunkPutDecision::Draining, None),
            BlindChunkPutResp::QuotaExceeded => (BlindChunkPutDecision::QuotaExceeded, None),
            BlindChunkPutResp::PowRequired {
                min_difficulty_bits,
            } => (BlindChunkPutDecision::Rejected, Some(min_difficulty_bits)),
            BlindChunkPutResp::AlreadyExists => (BlindChunkPutDecision::AlreadyExists, None),
            BlindChunkPutResp::Unauthorized => (BlindChunkPutDecision::Unauthorized, None),
            BlindChunkPutResp::Rejected => (BlindChunkPutDecision::Rejected, None),
        })
    }

    /// Outer-encrypts `raw_cipher_object`, solves PoW when required (capped at
    /// `MAX_CLIENT_BLIND_POW_BITS = 22`), and uploads to `custodian`.
    pub async fn blind_chunk_put(
        &self,
        custodian: EndpointId,
        keys: &BlindChunkKeys,
        raw_cipher_object: &[u8],
        ttl_ms: DropTtlMs,
    ) -> Result<BlindChunkPutDecision, FabricError> {
        let privileged = self.has_privileged_credential_for(custodian);
        let initial_pow = if privileged {
            0
        } else {
            solve_blind_chunk_pow_async(
                keys.blind_chunk_key,
                keys.write_vk,
                self.endpoint_id(),
                DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
            )
            .await
            .unwrap_or(0)
        };
        let mut envelope = BlindChunkEnvelopeV1::seal(keys, raw_cipher_object, initial_pow)
            .map_err(KernelError::from)?;
        let (decision, pow_required) = self
            .blind_chunk_put_raw(custodian, envelope.clone(), ttl_ms)
            .await?;
        if let Some(min_bits) = pow_required {
            if min_bits > MAX_CLIENT_BLIND_POW_BITS {
                return Ok(BlindChunkPutDecision::Rejected);
            }
            let Some(stronger_pow) = solve_blind_chunk_pow_async(
                keys.blind_chunk_key,
                keys.write_vk,
                self.endpoint_id(),
                min_bits,
            )
            .await
            else {
                return Ok(BlindChunkPutDecision::Rejected);
            };
            // `pow_nonce` is excluded from `sig`, so re-solving requires zero re-encryption/re-signing.
            envelope.pow_nonce = stronger_pow;
            let (retry_decision, _) = self
                .blind_chunk_put_raw(custodian, envelope, ttl_ms)
                .await?;
            return Ok(retry_decision);
        }
        Ok(decision)
    }

    /// Requests one outer blind-encrypted file chunk from `custodian` by `blind_chunk_key`.
    pub async fn blind_chunk_get(
        &self,
        custodian: EndpointId,
        blind_chunk_key: BlindChunkKey,
    ) -> Result<BlindChunkGetResp, FabricError> {
        let op_digest = blind_op_digest_chunk_get(blind_chunk_key);
        let (credential, _) = self.build_blind_admission_credential(
            custodian,
            *blind_chunk_key.as_bytes(),
            op_digest,
        );
        let (conn, stream) = self
            .open_blind_drop_stream(custodian, BlindDropStreamKind::ChunkGet)
            .await?;
        let req = BlindChunkGetReq {
            blind_chunk_key,
            credential,
        };
        if let Err(err) = self
            .send_frame_timed_ms(
                stream.as_ref(),
                Bytes::from(req.to_canonical_bytes()),
                PREAMBLE_TIMEOUT_MS,
            )
            .await
        {
            stream.close().await;
            conn.close().await;
            return Err(err);
        }
        let resp_bytes = match self.recv_frame_timed(stream.as_ref()).await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                stream.close().await;
                conn.close().await;
                return Err(FabricError::Transport(
                    "blind chunk get stream closed before reply".into(),
                ));
            }
            Err(err) => {
                stream.close().await;
                conn.close().await;
                return Err(err);
            }
        };
        stream.close().await;
        conn.close().await;

        if resp_bytes.len() > MAX_BLIND_CHUNK_FRAME_BYTES {
            return Err(KernelError::Decode(DecodeError::InvalidValue).into());
        }
        let resp =
            BlindChunkGetResp::from_canonical_bytes(&resp_bytes).map_err(KernelError::from)?;
        Ok(resp)
    }

    // ==================== Blob Tree Push & Transparent Fallback Fetch ====================

    /// Collects all local chunks belonging to `blob` with replication factor `k = 3` for
    /// `ManifestBranch` chunks and `k = 2` for leaf `DataChunk`s.
    async fn collect_blob_chunks_for_blind_push(
        &self,
        domain: AccessDomainId,
        blob: &BlobRef,
    ) -> Result<Vec<(BlobChunkId, usize)>, FabricError> {
        blob.validate()?;
        if blob.domain() != domain {
            return Err(KernelError::CrossDomainBlobForbidden.into());
        }
        let mut branch_ids: Vec<BlobChunkId> = Vec::new();
        let mut data_ids: Vec<BlobChunkId> = Vec::new();
        let mut seen_branches: BTreeSet<BlobChunkId> = BTreeSet::new();
        let mut seen_data: BTreeSet<BlobChunkId> = BTreeSet::new();

        match blob.manifest() {
            BlobManifestV1::Inline(chunks) => {
                for c in chunks {
                    if seen_data.insert(c.chunk_id()) {
                        data_ids.push(c.chunk_id());
                    }
                }
            }
            BlobManifestV1::Tree(root) => {
                let mut stack: Vec<ManifestBranchRef> = vec![(**root).clone()];
                while let Some(branch_ref) = stack.pop() {
                    let cid = branch_ref.chunk_id();
                    if !seen_branches.insert(cid) {
                        continue;
                    }
                    branch_ids.push(cid);
                    let Some(raw) = self.node.get_raw_blob_chunk(cid).await? else {
                        continue;
                    };
                    let obj =
                        CipherObjectV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                    let node = open_manifest_branch(domain, &branch_ref, &obj)?;
                    match node {
                        ManifestBranchNodeV1::Leaf(chunks) => {
                            for c in chunks {
                                if seen_data.insert(c.chunk_id()) {
                                    data_ids.push(c.chunk_id());
                                }
                            }
                        }
                        ManifestBranchNodeV1::Internal(children) => {
                            for child in children.into_iter().rev() {
                                stack.push(child);
                            }
                        }
                    }
                }
            }
        }

        let mut plan = Vec::with_capacity(branch_ids.len().saturating_add(data_ids.len()));
        for cid in branch_ids {
            plan.push((cid, BLIND_MANIFEST_REPLICATION_K));
        }
        for cid in data_ids {
            plan.push((cid, BLIND_DATA_CHUNK_REPLICATION_K));
        }
        Ok(plan)
    }

    async fn push_single_blob_chunk_to_blind(
        &self,
        phase_secret: &PhaseSecret,
        chunk_id: BlobChunkId,
        target_k: usize,
        skip_if_pushed: bool,
    ) -> Result<bool, FabricError> {
        let keys = derive_blind_chunk_keys(phase_secret, chunk_id);
        if skip_if_pushed
            && self
                .drop
                .lock()
                .is_ok_and(|st| st.blind_pushed_chunks.contains(&keys.blind_chunk_key))
        {
            return Ok(false);
        }
        let Some(raw) = self.node.get_raw_blob_chunk(chunk_id).await? else {
            return Ok(false);
        };
        let lookup_k = target_k.max(DHT_DEFAULT_REPLICATION_K);
        let custodians = self
            .discover_blind_targets_for_id(keys.blind_chunk_key.to_dht_node_id(), lookup_k)
            .await;
        if custodians.is_empty() {
            return Ok(false);
        }

        // Seal once per chunk and reuse across replicas (solving baseline PoW at most once for
        // unprivileged targets, and only re-solving `pow_nonce` if a custodian demands higher PoW).
        let mut envelope = BlindChunkEnvelopeV1::seal(&keys, &raw, 0).map_err(KernelError::from)?;
        let mut solved_bits = 0u8;

        let mut replicas = 0usize;
        for custodian in custodians {
            let privileged = self.has_privileged_credential_for(custodian);
            if !privileged
                && solved_bits < DEFAULT_BLIND_CHUNK_BASE_POW_BITS
                && let Some(nonce) = solve_blind_chunk_pow_async(
                    keys.blind_chunk_key,
                    keys.write_vk,
                    self.endpoint_id(),
                    DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
                )
                .await
            {
                envelope.pow_nonce = nonce;
                solved_bits = DEFAULT_BLIND_CHUNK_BASE_POW_BITS;
            }
            let Ok((mut decision, pow_required)) = self
                .blind_chunk_put_raw(custodian, envelope.clone(), DropTtlMs::default_ttl())
                .await
            else {
                continue;
            };
            if let Some(min_bits) = pow_required
                && min_bits <= MAX_CLIENT_BLIND_POW_BITS
                && let Some(stronger_pow) = solve_blind_chunk_pow_async(
                    keys.blind_chunk_key,
                    keys.write_vk,
                    self.endpoint_id(),
                    min_bits,
                )
                .await
            {
                envelope.pow_nonce = stronger_pow;
                solved_bits = solved_bits.max(min_bits);
                if let Ok((retry_decision, _)) = self
                    .blind_chunk_put_raw(custodian, envelope.clone(), DropTtlMs::default_ttl())
                    .await
                {
                    decision = retry_decision;
                }
            }
            if matches!(decision, BlindChunkPutDecision::Accepted { .. }) {
                replicas = replicas.saturating_add(1);
                if replicas >= target_k {
                    break;
                }
            }
        }
        if replicas > 0 {
            if let Ok(mut st) = self.drop.lock() {
                if st.blind_pushed_chunks.len() >= MAX_PUSHED_BLIND_CHUNKS_CACHE {
                    st.blind_pushed_chunks.clear();
                }
                st.blind_pushed_chunks.insert(keys.blind_chunk_key);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Explicitly uploads every local chunk of `blob` (`ManifestBranch` k=3, `DataChunk` k=2)
    /// to dedicated and/or Blind Kademlia DHT custodians with no protocol file-size ceiling.
    /// Returns the number of chunks successfully replicated to at least one custodian.
    pub async fn push_blob_to_blind_custodians(
        &self,
        domain: AccessDomainId,
        blob: &BlobRef,
    ) -> Result<usize, FabricError> {
        if !self.has_blind_drop_targets() {
            return Ok(0);
        }
        let dom = self
            .node
            .domain_state(domain)?
            .ok_or(KernelError::UnknownDomain)?;
        let phase_secret = self
            .node
            .domain_phase_secret(domain, dom.head())?
            .ok_or(KernelError::MissingPhaseSecret)?;
        let plan = self
            .collect_blob_chunks_for_blind_push(domain, blob)
            .await?;
        self.execute_blind_chunk_push_plan(&phase_secret, plan, false)
            .await
    }

    /// Background non-blocking automatic push invoked after committing local records with `BlobRef`s
    /// whose logical size is within `auto_blind_file_max_mb`.
    pub(crate) async fn auto_push_blobs_to_blind_custodians(
        &self,
        domain: AccessDomainId,
        phase: DomainControlId,
        blobs: Vec<BlobRef>,
    ) {
        if blobs.is_empty() || !self.has_blind_drop_targets() {
            return;
        }
        let Ok(Some(phase_secret)) = self.node.domain_phase_secret(domain, phase) else {
            return;
        };
        let mut combined_plan: Vec<(BlobChunkId, usize)> = Vec::new();
        let mut seen: BTreeMap<BlobChunkId, usize> = BTreeMap::new();
        for blob in &blobs {
            if let Ok(plan) = self.collect_blob_chunks_for_blind_push(domain, blob).await {
                for (cid, k) in plan {
                    seen.entry(cid)
                        .and_modify(|prev| *prev = (*prev).max(k))
                        .or_insert(k);
                }
            }
        }
        // Push manifest branches (k=3) before leaf data chunks (k=2).
        for (&cid, &k) in &seen {
            if k >= BLIND_MANIFEST_REPLICATION_K {
                combined_plan.push((cid, k));
            }
        }
        for (&cid, &k) in &seen {
            if k < BLIND_MANIFEST_REPLICATION_K {
                combined_plan.push((cid, k));
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort background automatic blind file push"
        )]
        let _ = self
            .execute_blind_chunk_push_plan(&phase_secret, combined_plan, true)
            .await;
    }

    async fn execute_blind_chunk_push_plan(
        &self,
        phase_secret: &PhaseSecret,
        plan: Vec<(BlobChunkId, usize)>,
        skip_if_pushed: bool,
    ) -> Result<usize, FabricError> {
        if plan.is_empty() {
            return Ok(0);
        }
        // Strictly O(1) bounded worker pool sharing the node-wide upload semaphore so concurrent
        // record commits and multi-GiB explicit pushes never fan out unbounded in-flight tasks.
        let worker_count = MAX_CONCURRENT_BLIND_CHUNK_UPLOADS.min(plan.len());
        let queue = Arc::new(std::sync::Mutex::new(VecDeque::from(plan)));
        let workers = (0..worker_count).map(|_| {
            let queue = Arc::clone(&queue);
            async move {
                let mut local_pushed = 0usize;
                loop {
                    let next_item = queue.lock().ok().and_then(|mut q| q.pop_front());
                    let Some((cid, target_k)) = next_item else {
                        break;
                    };
                    let Ok(_permit) = self.blind_chunk_upload_sem.acquire().await else {
                        break;
                    };
                    if self
                        .push_single_blob_chunk_to_blind(
                            phase_secret,
                            cid,
                            target_k,
                            skip_if_pushed,
                        )
                        .await?
                    {
                        local_pushed = local_pushed.saturating_add(1);
                    }
                }
                Ok::<usize, FabricError>(local_pushed)
            }
        });
        let results = join_all(workers).await;
        let mut pushed = 0usize;
        for res in results {
            pushed = pushed.saturating_add(res?);
        }
        Ok(pushed)
    }

    /// Returns accessible `PhaseSecret`s for `domain` ordered newest-first (current head first,
    /// followed by historical non-preempted phases in reverse topological order), deduplicated
    /// via cryptographic `phase_secret_commit` hashes and capped at `MAX_BLIND_FALLBACK_PHASES`.
    fn accessible_domain_phase_secrets_latest_first(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<PhaseSecret>, FabricError> {
        let all_map = self.node.domain_all_phase_secrets(domain)?;
        if all_map.is_empty() {
            return Ok(Vec::new());
        }
        let mut ordered: Vec<PhaseSecret> =
            Vec::with_capacity(all_map.len().min(MAX_BLIND_FALLBACK_PHASES));
        let mut seen_commits: BTreeSet<ContentHash> = BTreeSet::new();

        if let Some(dom) = self.node.domain_state(domain)?
            && let Some(head_sec) = self.node.domain_phase_secret(domain, dom.head())?
            && seen_commits.insert(derive_phase_secret_commit(domain, &head_sec))
        {
            ordered.push(head_sec);
        }
        for dc in self.node.domain_control_records(domain)?.into_iter().rev() {
            if ordered.len() >= MAX_BLIND_FALLBACK_PHASES {
                break;
            }
            if let Some(sec) = all_map.get(&dc.control_id())
                && seen_commits.insert(derive_phase_secret_commit(domain, sec))
            {
                ordered.push(sec.clone());
            }
        }
        for sec in all_map.into_values() {
            if ordered.len() >= MAX_BLIND_FALLBACK_PHASES {
                break;
            }
            if seen_commits.insert(derive_phase_secret_commit(domain, &sec)) {
                ordered.push(sec);
            }
        }
        Ok(ordered)
    }

    /// Transparently fetches missing `BlobChunkId`s for `domain` from configured dedicated blind
    /// custodians first and (unless `dedicated_only == true`) public Blind Kademlia DHT nodes,
    /// trying the last-matching phase (or latest `PhaseSecret`) first then up to
    /// `MAX_BLIND_FALLBACK_PHASES` historical accessible phases, verifying both outer blind AEAD
    /// + signature AND inner canonical `CipherObjectV1` domain/ID binding before persisting.
    pub(crate) async fn fetch_missing_chunks_from_blind_custodians(
        &self,
        domain: AccessDomainId,
        missing: &[BlobChunkId],
    ) -> Result<usize, FabricError> {
        if missing.is_empty() || !self.has_blind_drop_targets() {
            return Ok(0);
        }
        if self.is_domain_barrier_active(domain)? {
            return Ok(0);
        }
        let secrets = self.accessible_domain_phase_secrets_latest_first(domain)?;
        if secrets.is_empty() {
            return Ok(0);
        }

        let mut recovered: Vec<(BlobChunkId, Bytes)> = Vec::new();
        let mut fetched_ids: BTreeSet<BlobChunkId> = BTreeSet::new();
        let mut last_hit_phase_idx: Option<usize> = None;

        for &chunk_id in missing {
            if fetched_ids.contains(&chunk_id) {
                continue;
            }
            let probe_order = last_hit_phase_idx
                .into_iter()
                .chain((0..secrets.len()).filter(|&idx| Some(idx) != last_hit_phase_idx));
            'phase_loop: for phase_idx in probe_order {
                let secret = &secrets[phase_idx];
                let keys = derive_blind_chunk_keys(secret, chunk_id);
                let custodians = self
                    .discover_blind_read_targets_for_id(
                        keys.blind_chunk_key.to_dht_node_id(),
                        DHT_DEFAULT_REPLICATION_K,
                    )
                    .await;
                for custodian in custodians {
                    if let Ok(BlindChunkGetResp::Found(envelope)) =
                        self.blind_chunk_get(custodian, keys.blind_chunk_key).await
                        && let Ok(raw_cipher) =
                            envelope.open_and_verify_cipher_object(&keys, domain, chunk_id)
                    {
                        fetched_ids.insert(chunk_id);
                        recovered.push((chunk_id, raw_cipher));
                        last_hit_phase_idx = Some(phase_idx);
                        break 'phase_loop;
                    }
                }
            }
        }

        if recovered.is_empty() || self.is_domain_barrier_active(domain)? {
            return Ok(0);
        }
        let count = recovered.len();
        self.node.put_raw_blob_chunks_batch(recovered).await?;
        Ok(count)
    }
}
