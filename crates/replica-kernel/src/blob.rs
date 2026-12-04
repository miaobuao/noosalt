//! `Blob` primitive with `LSIZE / PSIZE` separation, transparent Zstd chunk
//! compression, `Off` dedup isolation, and AEAD-before-decompress `open_chunk`.

use std::fmt;
use std::num::NonZeroU32;

use protocol_core::{
    AEAD_TAG_BYTES, AccessDomainId, BlobChunkId, BlobCompressionPolicy, BlobCompressionV1,
    ChunkFingerprint, ChunkLogicalLen, ContentHash, DecodeError, Decoder, DomainIndexKey, Encoder,
    MAX_AEAD_CIPHERTEXT_BYTES, ObjectNonce, SchemaVersion, SymmetricKey, WireValue,
    aead_decrypt_detached, aead_encrypt, compress_blob_chunk, decompress_blob_chunk_exact_owned,
    derive_content_hash, derive_content_hash_parts,
};
use zeroize::Zeroizing;

use crate::error::KernelError;

/// Maximum permitted encoded (pre-AEAD) byte length of a single chunk (`5 MiB - 16 B` tag).
pub const MAX_ENCODED_CHUNK_BYTES: u32 = 5 * 1024 * 1024 - 16;
const _: () =
    assert!(MAX_ENCODED_CHUNK_BYTES as usize == MAX_AEAD_CIPHERTEXT_BYTES - AEAD_TAG_BYTES);

/// Maximum number of chunks permitted in a legacy flat scan constant.
pub const MAX_BLOB_CHUNKS: usize = 16_384;

/// Maximum fanout per Merkle B-tree manifest branch (`Leaf` descriptors or `Internal` child refs).
/// Depth 1 = 128 chunks (~128 MiB), depth 2 = 16,384 (~16 GiB), depth 3 = 2,097,152 (~2 TiB),
/// depth 4 = 268,435,456 (~256 TiB).
pub const MANIFEST_BRANCH_FANOUT: usize = 128;

/// Maximum number of data chunk descriptors stored inline in `BlobManifestV1::Inline`.
pub const MAX_INLINE_BLOB_CHUNKS: usize = MANIFEST_BRANCH_FANOUT;

/// Maximum Merkle B-tree height (`1` = Leaf branch, `2..=4` = Internal branches).
pub const MAX_MANIFEST_DEPTH: u8 = 4;

/// Maximum logical bytes readable in a single `read_blob_range` call (64 MiB).
pub const MAX_READ_BLOB_RANGE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum intersecting data chunks visited in a single `read_blob_range` call
/// (blocks crafted sub-64 MiB Merkle DAG amplification attacks).
pub const MAX_READ_BLOB_PLAN_CHUNKS: usize = 16_384;

/// Maximum `ManifestBranch` nodes traversed in a single `read_blob_range` call
/// (blocks crafted DAG branch-fanout amplification attacks).
pub const MAX_READ_BLOB_BRANCH_VISITS: usize = 4_096;

/// Per-chunk 32-byte Data Encryption Key (DEK): zeroized on drop, redacted in `Debug`,
/// and constant-time equality compared via `SymmetricKey`.
#[derive(Clone, Eq, PartialEq)]
pub struct ChunkKey(SymmetricKey);

impl ChunkKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SymmetricKey::from_bytes(bytes))
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }

    pub fn to_symmetric_key(&self) -> SymmetricKey {
        self.0.clone()
    }
}

impl fmt::Debug for ChunkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChunkKey([REDACTED])")
    }
}

impl Ord for ChunkKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.expose_secret().cmp(other.0.expose_secret())
    }
}

impl PartialOrd for ChunkKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Self-describing chunk codec + logical/encoded length binding.
/// Structurally eliminates:
/// - `logical_length == 0` or `> MAX_CHUNK_BYTES`
/// - `BlobCompressionV1::None` with `encoded_length != logical_length`
/// - `BlobCompressionV1::Zstd` with `encoded_length == 0` or `> MAX_ENCODED_CHUNK_BYTES`
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ChunkEncoding {
    None {
        logical_length: ChunkLogicalLen,
    },
    Zstd {
        logical_length: ChunkLogicalLen,
        encoded_length: NonZeroU32,
    },
}

impl ChunkEncoding {
    pub const fn none(logical_length: ChunkLogicalLen) -> Self {
        Self::None { logical_length }
    }

    pub fn compressed(
        logical_length: ChunkLogicalLen,
        encoded_length: u64,
    ) -> Result<Self, KernelError> {
        let raw = u32::try_from(encoded_length)
            .map_err(|_| KernelError::Core(protocol_core::CoreError::InvalidChunkLength))?;
        if raw == 0 || raw > MAX_ENCODED_CHUNK_BYTES {
            return Err(KernelError::Core(
                protocol_core::CoreError::InvalidChunkLength,
            ));
        }
        let encoded_length = NonZeroU32::new(raw).ok_or(KernelError::Core(
            protocol_core::CoreError::InvalidChunkLength,
        ))?;
        Ok(Self::Zstd {
            logical_length,
            encoded_length,
        })
    }

    pub fn from_parts(
        compression: BlobCompressionV1,
        logical_length: u64,
        encoded_length: u64,
    ) -> Result<Self, KernelError> {
        let logical_length = ChunkLogicalLen::try_from_u64(logical_length)?;
        match compression {
            BlobCompressionV1::None => {
                if encoded_length != logical_length.as_u64() {
                    return Err(KernelError::Core(
                        protocol_core::CoreError::InvalidChunkLength,
                    ));
                }
                Ok(Self::None { logical_length })
            }
            BlobCompressionV1::Zstd => Self::compressed(logical_length, encoded_length),
        }
    }

    pub const fn compression(self) -> BlobCompressionV1 {
        match self {
            Self::None { .. } => BlobCompressionV1::None,
            Self::Zstd { .. } => BlobCompressionV1::Zstd,
        }
    }

    pub const fn logical_len(self) -> ChunkLogicalLen {
        match self {
            Self::None { logical_length } | Self::Zstd { logical_length, .. } => logical_length,
        }
    }

    pub const fn logical_length(self) -> u64 {
        self.logical_len().as_u64()
    }

    pub const fn encoded_length(self) -> u64 {
        match self {
            Self::None { logical_length } => logical_length.as_u64(),
            Self::Zstd { encoded_length, .. } => encoded_length.get() as u64,
        }
    }

    pub const fn physical_length(self) -> u64 {
        self.encoded_length() + (AEAD_TAG_BYTES as u64)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CipherKind {
    DataChunk = 0,
    ManifestBranch = 1,
}

impl WireValue for CipherKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::DataChunk),
            1 => Ok(Self::ManifestBranch),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Public header visible to relays / Custody / network peers.
/// Carries ONLY physical `encoded_length` (PSIZE); NEVER exposes compression flag or `logical_length`!
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CipherHeaderV1 {
    kind: CipherKind,
    domain_id: AccessDomainId,
    encoded_length: u64,
    nonce: ObjectNonce,
}

impl CipherHeaderV1 {
    pub fn new(
        kind: CipherKind,
        domain_id: AccessDomainId,
        encoded_length: u64,
        nonce: ObjectNonce,
    ) -> Result<Self, DecodeError> {
        if encoded_length > u64::from(MAX_ENCODED_CHUNK_BYTES) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            kind,
            domain_id,
            encoded_length,
            nonce,
        })
    }

    pub const fn kind(&self) -> CipherKind {
        self.kind
    }

    pub const fn domain_id(&self) -> AccessDomainId {
        self.domain_id
    }

    pub const fn encoded_length(&self) -> u64 {
        self.encoded_length
    }

    pub const fn nonce(&self) -> ObjectNonce {
        self.nonce
    }

    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.encoded_length > u64::from(MAX_ENCODED_CHUNK_BYTES)
            || self.encoded_length.checked_add(16).is_none()
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for CipherHeaderV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.kind.encode(encoder);
        self.domain_id.encode(encoder);
        encoder.unsigned(self.encoded_length);
        self.nonce.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let kind = CipherKind::decode(decoder)?;
        let domain_id = AccessDomainId::decode(decoder)?;
        let encoded_length = decoder.unsigned()?;
        let nonce = ObjectNonce::decode(decoder)?;
        Self::new(kind, domain_id, encoded_length, nonce)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CipherObjectV1 {
    header: CipherHeaderV1,
    ciphertext: Vec<u8>,
}

impl CipherObjectV1 {
    pub fn new(header: CipherHeaderV1, ciphertext: Vec<u8>) -> Result<Self, DecodeError> {
        header.validate()?;
        let expected_ct_len = header
            .encoded_length
            .checked_add(AEAD_TAG_BYTES as u64)
            .ok_or(DecodeError::InvalidValue)?;
        if ciphertext.len() as u64 != expected_ct_len {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { header, ciphertext })
    }

    pub const fn header(&self) -> &CipherHeaderV1 {
        &self.header
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Decodes only the unencrypted `CipherHeaderV1` prefix to identify the owning `AccessDomainId`
    /// without allocating or copying the ciphertext payload.
    pub fn peek_domain_id(bytes: &[u8]) -> Result<AccessDomainId, DecodeError> {
        let mut decoder = Decoder::new(bytes);
        decoder.array(3)?;
        SchemaVersion::decode(&mut decoder)?;
        let header = CipherHeaderV1::decode(&mut decoder)?;
        Ok(header.domain_id())
    }

    pub fn id(&self) -> BlobChunkId {
        let mut prefix = Encoder::with_capacity(128);
        prefix.array(3);
        SchemaVersion.encode(&mut prefix);
        self.header.encode(&mut prefix);
        prefix.bytes_head(self.ciphertext.len() as u64);
        let hash = derive_content_hash_parts(&[prefix.as_bytes(), &self.ciphertext]);
        BlobChunkId::from_bytes(*hash.as_bytes())
    }
}

impl WireValue for CipherObjectV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.header.encode(encoder);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let header = CipherHeaderV1::decode(decoder)?;
        let ciphertext = decoder.bounded_bytes(MAX_AEAD_CIPHERTEXT_BYTES)?;
        Self::new(header, ciphertext)
    }
}

/// Private chunk descriptor stored inside encrypted `BlobRef` / `ManifestNode::Leaf`.
/// Separates `logical_length` (LSIZE) from `encoded_length` (PSIZE), records self-describing codec
/// tag, and commits to uncompressed `plaintext_hash` without coupling reads to any `PhaseSecret`.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ChunkDescriptor {
    chunk_id: BlobChunkId,
    domain_id: AccessDomainId,
    encoding: ChunkEncoding,
    key: ChunkKey,
    plaintext_hash: ContentHash,
}

impl ChunkDescriptor {
    pub fn new(
        chunk_id: BlobChunkId,
        domain_id: AccessDomainId,
        encoding: ChunkEncoding,
        key: ChunkKey,
        plaintext_hash: ContentHash,
    ) -> Self {
        Self {
            chunk_id,
            domain_id,
            encoding,
            key,
            plaintext_hash,
        }
    }

    pub const fn chunk_id(&self) -> BlobChunkId {
        self.chunk_id
    }

    pub const fn domain_id(&self) -> AccessDomainId {
        self.domain_id
    }

    pub const fn encoding(&self) -> ChunkEncoding {
        self.encoding
    }

    pub const fn compression(&self) -> BlobCompressionV1 {
        self.encoding.compression()
    }

    pub const fn logical_len(&self) -> ChunkLogicalLen {
        self.encoding.logical_len()
    }

    pub const fn logical_length(&self) -> u64 {
        self.encoding.logical_length()
    }

    pub const fn encoded_length(&self) -> u64 {
        self.encoding.encoded_length()
    }

    pub const fn physical_length(&self) -> u64 {
        self.encoding.physical_length()
    }

    pub const fn key(&self) -> &ChunkKey {
        &self.key
    }

    pub const fn plaintext_hash(&self) -> ContentHash {
        self.plaintext_hash
    }

    pub fn validate(&self) -> Result<(), KernelError> {
        // Invariants are enforced at construction via `ChunkEncoding`.
        Ok(())
    }
}

impl WireValue for ChunkDescriptor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.chunk_id.encode(encoder);
        self.domain_id.encode(encoder);
        encoder.unsigned(self.encoding.encoded_length());
        encoder.bytes(self.key.expose_secret());
        self.plaintext_hash.encode(encoder);
        encoder.unsigned(self.encoding.logical_length());
        self.encoding.compression().encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let chunk_id = BlobChunkId::decode(decoder)?;
        let domain_id = AccessDomainId::decode(decoder)?;
        let encoded_length = decoder.unsigned()?;
        let key_bytes: [u8; 32] = decoder.fixed_bytes()?;
        let plaintext_hash = ContentHash::decode(decoder)?;
        let logical_length = decoder.unsigned()?;
        let compression = BlobCompressionV1::decode(decoder)?;
        let encoding = ChunkEncoding::from_parts(compression, logical_length, encoded_length)
            .map_err(|_| DecodeError::InvalidValue)?;
        Ok(Self {
            chunk_id,
            domain_id,
            encoding,
            key: ChunkKey::from_bytes(key_bytes),
            plaintext_hash,
        })
    }
}

/// Authenticated pointer to an encrypted `CipherKind::ManifestBranch` node stored in chunk storage.
/// Structurally enforces:
/// - `1 <= height <= MAX_MANIFEST_DEPTH` (`1` = `Leaf`, `2..=4` = `Internal`)
/// - `1 <= encoded_length <= MAX_ENCODED_CHUNK_BYTES` (ManifestBranch is NEVER compressed)
/// - `subtree_logical_length > 0` and `subtree_physical_length > 0`
/// - `all_uncompressed` inductively binds whether every descendant data chunk has `BlobCompressionV1::None`
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ManifestBranchRef {
    chunk_id: BlobChunkId,
    domain_id: AccessDomainId,
    height: u8,
    encoded_length: NonZeroU32,
    subtree_logical_length: u64,
    subtree_physical_length: u64,
    all_uncompressed: bool,
    key: ChunkKey,
}

impl ManifestBranchRef {
    #[expect(
        clippy::too_many_arguments,
        reason = "validated constructor binding all authenticated branch invariants atomically"
    )]
    pub fn new(
        chunk_id: BlobChunkId,
        domain_id: AccessDomainId,
        height: u8,
        encoded_length: u64,
        subtree_logical_length: u64,
        subtree_physical_length: u64,
        all_uncompressed: bool,
        key: ChunkKey,
    ) -> Result<Self, KernelError> {
        if height == 0 || height > MAX_MANIFEST_DEPTH {
            return Err(KernelError::InvalidBlobRange);
        }
        let raw_encoded = u32::try_from(encoded_length)
            .map_err(|_| KernelError::Core(protocol_core::CoreError::InvalidChunkLength))?;
        if raw_encoded == 0 || raw_encoded > MAX_ENCODED_CHUNK_BYTES {
            return Err(KernelError::Core(
                protocol_core::CoreError::InvalidChunkLength,
            ));
        }
        let encoded_length = NonZeroU32::new(raw_encoded).ok_or(KernelError::Core(
            protocol_core::CoreError::InvalidChunkLength,
        ))?;
        if subtree_logical_length == 0 || subtree_physical_length == 0 {
            return Err(KernelError::InvalidBlobRange);
        }
        Ok(Self {
            chunk_id,
            domain_id,
            height,
            encoded_length,
            subtree_logical_length,
            subtree_physical_length,
            all_uncompressed,
            key,
        })
    }

    pub const fn chunk_id(&self) -> BlobChunkId {
        self.chunk_id
    }

    pub const fn domain_id(&self) -> AccessDomainId {
        self.domain_id
    }

    pub const fn height(&self) -> u8 {
        self.height
    }

    pub const fn encoded_length(&self) -> u64 {
        self.encoded_length.get() as u64
    }

    pub const fn physical_length(&self) -> u64 {
        self.encoded_length() + (AEAD_TAG_BYTES as u64)
    }

    pub const fn subtree_logical_length(&self) -> u64 {
        self.subtree_logical_length
    }

    pub const fn subtree_physical_length(&self) -> u64 {
        self.subtree_physical_length
    }

    pub const fn all_uncompressed(&self) -> bool {
        self.all_uncompressed
    }

    pub const fn key(&self) -> &ChunkKey {
        &self.key
    }
}

impl WireValue for ManifestBranchRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(9);
        SchemaVersion.encode(encoder);
        self.chunk_id.encode(encoder);
        self.domain_id.encode(encoder);
        encoder.unsigned(u64::from(self.height));
        encoder.unsigned(self.encoded_length());
        encoder.unsigned(self.subtree_logical_length);
        encoder.unsigned(self.subtree_physical_length);
        encoder.boolean(self.all_uncompressed);
        encoder.bytes(self.key.expose_secret());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        let chunk_id = BlobChunkId::decode(decoder)?;
        let domain_id = AccessDomainId::decode(decoder)?;
        let height = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let encoded_length = decoder.unsigned()?;
        let subtree_logical_length = decoder.unsigned()?;
        let subtree_physical_length = decoder.unsigned()?;
        let all_uncompressed = decoder.boolean()?;
        let key_bytes: [u8; 32] = decoder.fixed_bytes()?;
        Self::new(
            chunk_id,
            domain_id,
            height,
            encoded_length,
            subtree_logical_length,
            subtree_physical_length,
            all_uncompressed,
            ChunkKey::from_bytes(key_bytes),
        )
        .map_err(|_| DecodeError::InvalidValue)
    }
}

/// Plaintext body encrypted inside a `CipherKind::ManifestBranch` chunk (never Zstd-compressed).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestBranchNodeV1 {
    /// Height 1: leaf branch containing `1..=MANIFEST_BRANCH_FANOUT` data chunk descriptors.
    Leaf(Vec<ChunkDescriptor>),
    /// Height `2..=MAX_MANIFEST_DEPTH`: internal branch containing `1..=MANIFEST_BRANCH_FANOUT`
    /// uniform-height child `ManifestBranchRef`s.
    Internal(Vec<ManifestBranchRef>),
}

impl ManifestBranchNodeV1 {
    /// Validates fanout, uniform child domain/height, 64-bit length sum conservation,
    /// and returns `(height, subtree_logical_length, subtree_physical_length, all_uncompressed)`.
    pub fn summarize(
        &self,
        expected_domain: AccessDomainId,
    ) -> Result<(u8, u64, u64, bool), KernelError> {
        match self {
            Self::Leaf(chunks) => {
                if chunks.is_empty() || chunks.len() > MANIFEST_BRANCH_FANOUT {
                    return Err(KernelError::InvalidBlobRange);
                }
                let mut sum_logical: u64 = 0;
                let mut sum_physical: u64 = 0;
                let mut all_uncompressed = true;
                for chunk in chunks {
                    if chunk.domain_id() != expected_domain {
                        return Err(KernelError::CrossDomainBlobForbidden);
                    }
                    if chunk.compression() != BlobCompressionV1::None {
                        all_uncompressed = false;
                    }
                    sum_logical = sum_logical
                        .checked_add(chunk.logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    sum_physical = sum_physical
                        .checked_add(chunk.physical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                }
                Ok((1, sum_logical, sum_physical, all_uncompressed))
            }
            Self::Internal(children) => {
                if children.is_empty() || children.len() > MANIFEST_BRANCH_FANOUT {
                    return Err(KernelError::InvalidBlobRange);
                }
                let child_height = children[0].height();
                if child_height == 0 || child_height >= MAX_MANIFEST_DEPTH {
                    return Err(KernelError::InvalidBlobRange);
                }
                let mut sum_logical: u64 = 0;
                let mut sum_physical: u64 = 0;
                let mut all_uncompressed = true;
                for child in children {
                    if child.domain_id() != expected_domain {
                        return Err(KernelError::CrossDomainBlobForbidden);
                    }
                    if child.height() != child_height {
                        return Err(KernelError::InvalidBlobRange);
                    }
                    if !child.all_uncompressed() {
                        all_uncompressed = false;
                    }
                    sum_logical = sum_logical
                        .checked_add(child.subtree_logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    sum_physical = sum_physical
                        .checked_add(child.subtree_physical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                }
                Ok((
                    child_height.saturating_add(1),
                    sum_logical,
                    sum_physical,
                    all_uncompressed,
                ))
            }
        }
    }
}

impl WireValue for ManifestBranchNodeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Leaf(chunks) => {
                encoder.unsigned(0);
                encoder.array(chunks.len() as u64);
                for chunk in chunks {
                    chunk.encode(encoder);
                }
            }
            Self::Internal(children) => {
                encoder.unsigned(1);
                encoder.array(children.len() as u64);
                for child in children {
                    child.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => {
                let count = decoder.bounded_array_len_max(MANIFEST_BRANCH_FANOUT)?;
                if count == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut chunks = Vec::new();
                for _ in 0..count {
                    chunks.push(ChunkDescriptor::decode(decoder)?);
                }
                Ok(Self::Leaf(chunks))
            }
            1 => {
                let count = decoder.bounded_array_len_max(MANIFEST_BRANCH_FANOUT)?;
                if count == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut children = Vec::new();
                for _ in 0..count {
                    children.push(ManifestBranchRef::decode(decoder)?);
                }
                Ok(Self::Internal(children))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Self-contained Blob manifest representation:
/// - `Inline`: `0..=MAX_INLINE_BLOB_CHUNKS` direct chunk descriptors (zero extra hops for small blobs).
/// - `Tree`: root pointer to an encrypted Merkle B-tree of `CipherKind::ManifestBranch` chunks.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BlobManifestV1 {
    Inline(Vec<ChunkDescriptor>),
    Tree(Box<ManifestBranchRef>),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlobRef {
    domain: AccessDomainId,
    total_logical_length: u64,
    total_physical_length: u64,
    manifest: BlobManifestV1,
}

impl BlobRef {
    /// Constructs a validated inline `BlobRef` (`0..=MAX_INLINE_BLOB_CHUNKS`), deriving
    /// `total_logical_length` and `total_physical_length` directly from `chunks` and rejecting
    /// cross-domain or oversized inline chunk lists.
    pub fn new(domain: AccessDomainId, chunks: Vec<ChunkDescriptor>) -> Result<Self, KernelError> {
        if chunks.len() > MAX_INLINE_BLOB_CHUNKS {
            return Err(KernelError::InvalidBlobRange);
        }
        let mut total_logical_length: u64 = 0;
        let mut total_physical_length: u64 = 0;
        for chunk in &chunks {
            if chunk.domain_id != domain {
                return Err(KernelError::CrossDomainBlobForbidden);
            }
            total_logical_length = total_logical_length
                .checked_add(chunk.logical_length())
                .ok_or(KernelError::InvalidBlobRange)?;
            total_physical_length = total_physical_length
                .checked_add(chunk.physical_length())
                .ok_or(KernelError::InvalidBlobRange)?;
        }
        Ok(Self {
            domain,
            total_logical_length,
            total_physical_length,
            manifest: BlobManifestV1::Inline(chunks),
        })
    }

    /// Constructs a validated Merkle B-tree `BlobRef` rooted at `root`.
    pub fn from_tree(domain: AccessDomainId, root: ManifestBranchRef) -> Result<Self, KernelError> {
        if root.domain_id() != domain {
            return Err(KernelError::CrossDomainBlobForbidden);
        }
        if root.height() == 0 || root.height() > MAX_MANIFEST_DEPTH {
            return Err(KernelError::InvalidBlobRange);
        }
        let total_logical_length = root.subtree_logical_length();
        let total_physical_length = root.subtree_physical_length();
        Ok(Self {
            domain,
            total_logical_length,
            total_physical_length,
            manifest: BlobManifestV1::Tree(Box::new(root)),
        })
    }

    pub const fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub const fn total_logical_length(&self) -> u64 {
        self.total_logical_length
    }

    pub const fn total_physical_length(&self) -> u64 {
        self.total_physical_length
    }

    pub const fn manifest(&self) -> &BlobManifestV1 {
        &self.manifest
    }

    /// Returns the inline chunk descriptors (empty slice for `Tree` manifests).
    pub fn chunks(&self) -> &[ChunkDescriptor] {
        match &self.manifest {
            BlobManifestV1::Inline(chunks) => chunks,
            BlobManifestV1::Tree(_) => &[],
        }
    }

    pub fn tree_root(&self) -> Option<&ManifestBranchRef> {
        match &self.manifest {
            BlobManifestV1::Inline(_) => None,
            BlobManifestV1::Tree(root) => Some(root),
        }
    }

    pub fn has_compressed_chunks(&self) -> bool {
        match &self.manifest {
            BlobManifestV1::Inline(chunks) => chunks
                .iter()
                .any(|c| c.compression() != BlobCompressionV1::None),
            BlobManifestV1::Tree(root) => !root.all_uncompressed(),
        }
    }

    pub fn validate(&self) -> Result<(), KernelError> {
        match &self.manifest {
            BlobManifestV1::Inline(chunks) => {
                if chunks.len() > MAX_INLINE_BLOB_CHUNKS {
                    return Err(KernelError::InvalidBlobRange);
                }
                let mut sum_logical: u64 = 0;
                let mut sum_physical: u64 = 0;
                for chunk in chunks {
                    if chunk.domain_id != self.domain {
                        return Err(KernelError::CrossDomainBlobForbidden);
                    }
                    sum_logical = sum_logical
                        .checked_add(chunk.logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    sum_physical = sum_physical
                        .checked_add(chunk.physical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                }
                if sum_logical != self.total_logical_length
                    || sum_physical != self.total_physical_length
                {
                    return Err(KernelError::InvalidBlobRange);
                }
                Ok(())
            }
            BlobManifestV1::Tree(root) => {
                if root.domain_id() != self.domain {
                    return Err(KernelError::CrossDomainBlobForbidden);
                }
                if root.height() == 0
                    || root.height() > MAX_MANIFEST_DEPTH
                    || root.subtree_logical_length() != self.total_logical_length
                    || root.subtree_physical_length() != self.total_physical_length
                {
                    return Err(KernelError::InvalidBlobRange);
                }
                Ok(())
            }
        }
    }

    /// Returns the immediate root chunk IDs referenced directly by this `BlobRef`
    /// (all inline data chunk IDs for `Inline`, or `[root.chunk_id()]` for `Tree`).
    pub fn chunk_ids(&self) -> Vec<BlobChunkId> {
        match &self.manifest {
            BlobManifestV1::Inline(chunks) => {
                chunks.iter().map(ChunkDescriptor::chunk_id).collect()
            }
            BlobManifestV1::Tree(root) => vec![root.chunk_id()],
        }
    }
}

impl WireValue for BlobRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.unsigned(self.total_logical_length);
        encoder.unsigned(self.total_physical_length);
        match &self.manifest {
            BlobManifestV1::Inline(chunks) => {
                encoder.unsigned(0);
                encoder.array(chunks.len() as u64);
                for chunk in chunks {
                    chunk.encode(encoder);
                }
            }
            BlobManifestV1::Tree(root) => {
                encoder.unsigned(1);
                root.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let declared_logical = decoder.unsigned()?;
        let declared_physical = decoder.unsigned()?;
        let blob = match decoder.unsigned()? {
            0 => {
                let count = decoder.bounded_array_len_max(MAX_INLINE_BLOB_CHUNKS)?;
                let mut chunks = Vec::new();
                for _ in 0..count {
                    chunks.push(ChunkDescriptor::decode(decoder)?);
                }
                Self::new(domain, chunks).map_err(|_| DecodeError::InvalidValue)?
            }
            1 => {
                let root = ManifestBranchRef::decode(decoder)?;
                Self::from_tree(domain, root).map_err(|_| DecodeError::InvalidValue)?
            }
            _ => return Err(DecodeError::UnsupportedProfile),
        };
        if blob.total_logical_length != declared_logical
            || blob.total_physical_length != declared_physical
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(blob)
    }
}

/// Result of sealing one plaintext chunk: either a freshly encrypted `CipherObjectV1` paired with
/// its matching `ChunkDescriptor` and write-side dedup `fingerprint`, or a deduplicated reuse of an
/// existing `ChunkDescriptor`.
pub enum SealedChunk {
    Fresh {
        object: CipherObjectV1,
        descriptor: ChunkDescriptor,
        fingerprint: ChunkFingerprint,
    },
    Deduplicated {
        descriptor: ChunkDescriptor,
    },
}

impl SealedChunk {
    pub const fn descriptor(&self) -> &ChunkDescriptor {
        match self {
            Self::Fresh { descriptor, .. } | Self::Deduplicated { descriptor } => descriptor,
        }
    }

    pub const fn is_fresh(&self) -> bool {
        matches!(self, Self::Fresh { .. })
    }

    pub fn into_parts(self) -> (Option<CipherObjectV1>, ChunkDescriptor) {
        match self {
            Self::Fresh {
                object, descriptor, ..
            } => (Some(object), descriptor),
            Self::Deduplicated { descriptor } => (None, descriptor),
        }
    }
}

/// Evaluates whether an existing deduplicated `ChunkDescriptor` may be reused under `policy`,
/// `index_domain`, `logical_length`, and `plaintext_hash`.
/// Enforces domain isolation, exact logical length and committing plaintext-hash match, and `Off`
/// dedup isolation. (Phase isolation is enforced by keying the write-side dedup index on
/// `(domain, phase, fp)`.)
pub fn is_dedup_candidate_allowed(
    policy: BlobCompressionPolicy,
    index_domain: AccessDomainId,
    logical_length: ChunkLogicalLen,
    plaintext_hash: ContentHash,
    existing: &ChunkDescriptor,
) -> bool {
    if existing.domain_id() != index_domain
        || existing.logical_len() != logical_length
        || existing.plaintext_hash() != plaintext_hash
    {
        return false;
    }
    match policy {
        BlobCompressionPolicy::Off => existing.compression() == BlobCompressionV1::None,
        BlobCompressionPolicy::Auto(_) => true,
    }
}

/// Step 1 of fail-closed `open_chunk`: validates descriptor invariants,
/// header/domain/kind/length binding, and exact AEAD tag overhead strictly BEFORE AEAD/Zstd.
pub fn verify_chunk_header_binding(
    index_domain: AccessDomainId,
    descriptor: &ChunkDescriptor,
    header: &CipherHeaderV1,
    ciphertext_len: usize,
) -> Result<(), KernelError> {
    if header.kind() != CipherKind::DataChunk
        || header.domain_id() != descriptor.domain_id()
        || descriptor.domain_id() != index_domain
        || header.encoded_length() != descriptor.encoded_length()
    {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    if ciphertext_len as u64 != descriptor.physical_length() {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    Ok(())
}

/// Computes the slice bounds `(sel_start, sel_end)` inside a chunk `[chunk_start, chunk_start + logical_length)`
/// that intersect requested logical range `[req_start, req_end)`, failing closed on arithmetic overflow.
pub fn compute_chunk_overlap(
    chunk_start: u64,
    logical_length: ChunkLogicalLen,
    req_start: u64,
    req_end: u64,
) -> Result<Option<(usize, usize)>, KernelError> {
    let chunk_end = chunk_start
        .checked_add(logical_length.as_u64())
        .ok_or(KernelError::InvalidBlobRange)?;
    let overlap_start = chunk_start.max(req_start);
    let overlap_end = chunk_end.min(req_end);
    if overlap_start < overlap_end {
        let sel_start = usize::try_from(overlap_start - chunk_start)
            .map_err(|_| KernelError::InvalidBlobRange)?;
        let sel_end = usize::try_from(overlap_end - chunk_start)
            .map_err(|_| KernelError::InvalidBlobRange)?;
        Ok(Some((sel_start, sel_end)))
    } else {
        Ok(None)
    }
}

/// Seals one FastCDC plaintext chunk with transparent Zstd compression and `Off` dedup isolation.
pub fn seal_chunk<F>(
    index: &DomainIndexKey,
    plaintext: &[u8],
    policy: BlobCompressionPolicy,
    dedup_lookup: F,
    chunk_key: ChunkKey,
    nonce: ObjectNonce,
) -> Result<SealedChunk, KernelError>
where
    F: FnOnce(ChunkFingerprint) -> Option<ChunkDescriptor>,
{
    let logical_len = ChunkLogicalLen::try_from_usize(plaintext.len())?;
    let fingerprint = index.fingerprint(plaintext);
    let plaintext_hash = derive_content_hash(plaintext);

    // Check plaintext fingerprint dedup, enforcing domain, logical-length, plaintext-hash, and Off compression isolation.
    if let Some(existing) = dedup_lookup(fingerprint)
        && is_dedup_candidate_allowed(
            policy,
            index.domain(),
            logical_len,
            plaintext_hash,
            &existing,
        )
    {
        return Ok(SealedChunk::Deduplicated {
            descriptor: existing,
        });
    }

    let compressed = compress_blob_chunk(plaintext, policy);
    let encoding = ChunkEncoding::from_parts(
        compressed.codec(),
        logical_len.as_u64(),
        compressed.len() as u64,
    )?;
    let header = CipherHeaderV1::new(
        CipherKind::DataChunk,
        index.domain(),
        encoding.encoded_length(),
        nonce,
    )?;
    let aad = header.to_canonical_bytes();
    let sym_key = chunk_key.to_symmetric_key();
    let boxed = aead_encrypt(&sym_key, nonce, &aad, compressed.as_bytes())?;
    let (_, ciphertext) = boxed.into_parts();
    let object = CipherObjectV1::new(header, ciphertext)?;
    let chunk_id = object.id();
    let descriptor = ChunkDescriptor::new(
        chunk_id,
        index.domain(),
        encoding,
        chunk_key,
        plaintext_hash,
    );
    Ok(SealedChunk::Fresh {
        object,
        descriptor,
        fingerprint,
    })
}

pub(crate) fn cipher_header_aad(header: &CipherHeaderV1) -> Vec<u8> {
    header.to_canonical_bytes()
}

pub(crate) fn verify_chunk_plaintext_hash(plaintext: &[u8], expected: ContentHash) -> bool {
    derive_content_hash(plaintext) == expected
}

/// Fail-closed chunk read pipeline (phase-secret independent):
/// 1. Binding & header validation;
/// 2. XChaCha20-Poly1305 AEAD verification & decryption strictly BEFORE `zstd-sys`;
/// 3. Exact-length `None` or bounded single-frame `Zstd` (`window_log <= 22`, zero trailing bytes);
/// 4. Unkeyed BLAKE3 `plaintext_hash` verification on uncompressed plaintext.
pub fn open_chunk(
    expected_domain: AccessDomainId,
    descriptor: &ChunkDescriptor,
    object: &CipherObjectV1,
) -> Result<Zeroizing<Vec<u8>>, KernelError> {
    // Step 1: Header & binding verification strictly BEFORE touching AEAD or zstd-sys
    verify_chunk_header_binding(
        expected_domain,
        descriptor,
        object.header(),
        object.ciphertext().len(),
    )?;
    if object.id() != descriptor.chunk_id() {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }

    // Step 2: AEAD verify & decrypt strictly BEFORE touching zstd-sys (zero ciphertext clone!)
    let aad = cipher_header_aad(object.header());
    let sym_key = descriptor.key().to_symmetric_key();
    let opened =
        aead_decrypt_detached(&sym_key, object.header().nonce(), object.ciphertext(), &aad)?;

    // Step 3: Fail-closed bounded single-frame decompression with exact logical_length check
    let plaintext = decompress_blob_chunk_exact_owned(
        descriptor.compression(),
        opened,
        descriptor.logical_len(),
    )?;

    // Step 4: Verify committing plaintext hash over uncompressed plaintext
    if !verify_chunk_plaintext_hash(&plaintext, descriptor.plaintext_hash()) {
        return Err(KernelError::Core(
            protocol_core::CoreError::FingerprintMismatch,
        ));
    }
    Ok(plaintext)
}

/// Pre-AEAD binding check for `CipherKind::ManifestBranch` chunks:
/// enforces kind separation (`ManifestBranch != DataChunk`), domain isolation,
/// encoded length binding, and exact AEAD tag overhead strictly BEFORE decryption.
pub fn verify_manifest_branch_header_binding(
    expected_domain: AccessDomainId,
    branch_ref: &ManifestBranchRef,
    header: &CipherHeaderV1,
    ciphertext_len: usize,
) -> Result<(), KernelError> {
    if header.kind() != CipherKind::ManifestBranch
        || header.domain_id() != branch_ref.domain_id()
        || branch_ref.domain_id() != expected_domain
        || header.encoded_length() != branch_ref.encoded_length()
    {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    if ciphertext_len as u64 != branch_ref.physical_length() {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    Ok(())
}

/// Seals a `ManifestBranchNodeV1` into an uncompressed, XChaCha20-Poly1305 authenticated
/// `CipherKind::ManifestBranch` chunk and returns `(CipherObjectV1, ManifestBranchRef)`.
pub fn seal_manifest_branch(
    domain: AccessDomainId,
    node: &ManifestBranchNodeV1,
    chunk_key: ChunkKey,
    nonce: ObjectNonce,
) -> Result<(CipherObjectV1, ManifestBranchRef), KernelError> {
    let (height, subtree_logical, subtree_physical, all_uncompressed) = node.summarize(domain)?;
    let encoded = node.to_canonical_bytes();
    let encoded_len = encoded.len() as u64;
    if encoded_len == 0 || encoded_len > u64::from(MAX_ENCODED_CHUNK_BYTES) {
        return Err(KernelError::Core(
            protocol_core::CoreError::InvalidChunkLength,
        ));
    }
    let header = CipherHeaderV1::new(CipherKind::ManifestBranch, domain, encoded_len, nonce)?;
    let aad = cipher_header_aad(&header);
    let sym_key = chunk_key.to_symmetric_key();
    let boxed = aead_encrypt(&sym_key, nonce, &aad, &encoded)?;
    let (_, ciphertext) = boxed.into_parts();
    let object = CipherObjectV1::new(header, ciphertext)?;
    let chunk_id = object.id();
    let branch_ref = ManifestBranchRef::new(
        chunk_id,
        domain,
        height,
        encoded_len,
        subtree_logical,
        subtree_physical,
        all_uncompressed,
        chunk_key,
    )?;
    Ok((object, branch_ref))
}

pub(crate) fn decode_manifest_branch_node(
    bytes: &[u8],
) -> Result<ManifestBranchNodeV1, DecodeError> {
    ManifestBranchNodeV1::from_canonical_bytes(bytes)
}

/// Fail-closed AEAD-before-decode pipeline for `CipherKind::ManifestBranch`:
/// 1. Validates header/domain/kind/length/chunk_id binding strictly BEFORE AEAD;
/// 2. Verifies & decrypts XChaCha20-Poly1305 ciphertext strictly BEFORE CBOR parsing;
/// 3. Decodes canonical CBOR `ManifestBranchNodeV1` (zero compression);
/// 4. Verifies exact height match, child domain isolation, 64-bit length sum conservation,
///    and inductive `all_uncompressed` integrity.
pub fn open_manifest_branch(
    expected_domain: AccessDomainId,
    branch_ref: &ManifestBranchRef,
    object: &CipherObjectV1,
) -> Result<ManifestBranchNodeV1, KernelError> {
    verify_manifest_branch_header_binding(
        expected_domain,
        branch_ref,
        object.header(),
        object.ciphertext().len(),
    )?;
    if object.id() != branch_ref.chunk_id() {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    let aad = cipher_header_aad(object.header());
    let sym_key = branch_ref.key().to_symmetric_key();
    let opened =
        aead_decrypt_detached(&sym_key, object.header().nonce(), object.ciphertext(), &aad)?;
    if opened.len() as u64 != branch_ref.encoded_length() {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    let node = decode_manifest_branch_node(&opened)?;
    let (actual_height, sum_logical, sum_physical, actual_all_uncompressed) =
        node.summarize(expected_domain)?;
    if actual_height != branch_ref.height()
        || sum_logical != branch_ref.subtree_logical_length()
        || sum_physical != branch_ref.subtree_physical_length()
    {
        return Err(KernelError::InvalidBlobRange);
    }
    if branch_ref.all_uncompressed() && !actual_all_uncompressed {
        return Err(KernelError::CompressionForbiddenForObject);
    }
    if !branch_ref.all_uncompressed() && actual_all_uncompressed {
        return Err(KernelError::InvalidBlobRange);
    }
    Ok(node)
}

/// Computes overlapping `(child_start, child_index)` spans of an `Internal` manifest branch for
/// requested logical range `[offset, end)` and returns them in **reverse** order so pushing onto
/// a LIFO traversal stack visits matching subtrees strictly left-to-right.
/// Rejects any 64-bit cursor overflow fail-closed with `KernelError::InvalidBlobRange`.
pub fn plan_internal_branch_children_reverse(
    node_start: u64,
    offset: u64,
    end: u64,
    children: &[ManifestBranchRef],
) -> Result<Vec<(u64, usize)>, KernelError> {
    let mut child_spans: Vec<(u64, usize)> = Vec::with_capacity(children.len());
    let mut cursor = node_start;
    for (idx, child) in children.iter().enumerate() {
        let c_start = cursor;
        let c_end = c_start
            .checked_add(child.subtree_logical_length())
            .ok_or(KernelError::InvalidBlobRange)?;
        cursor = c_end;
        if c_start < end && c_end > offset {
            child_spans.push((c_start, idx));
        }
    }
    let mut left = 0usize;
    let mut right = child_spans.len();
    while left + 1 < right {
        right -= 1;
        child_spans.swap(left, right);
        left += 1;
    }
    Ok(child_spans)
}

/// Reads an arbitrary logical byte range `[offset, offset + len)` within `expected_domain` by
/// traversing ONLY intersecting Merkle B-tree manifest branches (when `Tree`) and
/// decrypting/decompressing ONLY intersecting FastCDC data chunks.
pub fn read_blob_range<F>(
    expected_domain: AccessDomainId,
    blob: &BlobRef,
    offset: u64,
    len: u64,
    mut fetch_chunk: F,
) -> Result<Vec<u8>, KernelError>
where
    F: FnMut(BlobChunkId) -> Option<CipherObjectV1>,
{
    if blob.domain() != expected_domain {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    blob.validate()?;
    let end = offset
        .checked_add(len)
        .ok_or(KernelError::InvalidBlobRange)?;
    if end > blob.total_logical_length() || len > MAX_READ_BLOB_RANGE_BYTES {
        return Err(KernelError::InvalidBlobRange);
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    if let Ok(cap) = usize::try_from(len) {
        out.try_reserve(cap)
            .map_err(|_| KernelError::QuotaExceeded)?;
    }
    let mut visited_chunks: usize = 0;

    let mut read_leaf_slice =
        |leaf_start: u64, chunks: &[ChunkDescriptor], fetch: &mut F| -> Result<(), KernelError> {
            let mut cursor = leaf_start;
            for chunk in chunks {
                let chunk_start = cursor;
                if chunk_start >= end {
                    break;
                }
                let chunk_end = chunk_start
                    .checked_add(chunk.logical_length())
                    .ok_or(KernelError::InvalidBlobRange)?;
                cursor = chunk_end;

                if let Some((sel_start, sel_end)) =
                    compute_chunk_overlap(chunk_start, chunk.logical_len(), offset, end)?
                {
                    visited_chunks = visited_chunks.saturating_add(1);
                    if visited_chunks > MAX_READ_BLOB_PLAN_CHUNKS {
                        return Err(KernelError::QuotaExceeded);
                    }
                    let obj = fetch(chunk.chunk_id()).ok_or(KernelError::MissingBlobChunk)?;
                    let plain = open_chunk(expected_domain, chunk, &obj)?;
                    let slice = plain
                        .get(sel_start..sel_end)
                        .ok_or(KernelError::InvalidBlobRange)?;
                    out.extend_from_slice(slice);
                }
            }
            Ok(())
        };

    match blob.manifest() {
        BlobManifestV1::Inline(chunks) => {
            read_leaf_slice(0, chunks, &mut fetch_chunk)?;
        }
        BlobManifestV1::Tree(root) => {
            // Iterative depth-first traversal (bounded by MAX_MANIFEST_DEPTH = 4 and MAX_READ_BLOB_BRANCH_VISITS).
            let mut stack: Vec<(u64, ManifestBranchRef)> = vec![(0, (**root).clone())];
            let mut branch_visits: usize = 0;
            while let Some((node_start, branch_ref)) = stack.pop() {
                let node_end = node_start
                    .checked_add(branch_ref.subtree_logical_length())
                    .ok_or(KernelError::InvalidBlobRange)?;
                if node_start >= end || node_end <= offset {
                    continue;
                }
                branch_visits = branch_visits.saturating_add(1);
                if branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                    return Err(KernelError::QuotaExceeded);
                }
                let obj =
                    fetch_chunk(branch_ref.chunk_id()).ok_or(KernelError::MissingBlobChunk)?;
                let node = open_manifest_branch(expected_domain, &branch_ref, &obj)?;
                match node {
                    ManifestBranchNodeV1::Leaf(chunks) => {
                        read_leaf_slice(node_start, &chunks, &mut fetch_chunk)?;
                    }
                    ManifestBranchNodeV1::Internal(children) => {
                        let rev_spans = plan_internal_branch_children_reverse(
                            node_start, offset, end, &children,
                        )?;
                        for (c_start, idx) in rev_spans {
                            stack.push((c_start, children[idx].clone()));
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_core::PhaseSecret;

    #[test]
    fn seal_chunk_off_policy_rejects_compressed_dedup_and_enforces_domain_phase_isolation() {
        let domain = AccessDomainId::from_bytes([0x11; 32]);
        let other_domain = AccessDomainId::from_bytes([0x22; 32]);
        let phase_secret = PhaseSecret::from_bytes([0x55; 32]);
        let index = DomainIndexKey::derive_from_phase_secret(domain, &phase_secret);
        let plaintext = vec![b'A'; 4096];
        let pt_len = ChunkLogicalLen::try_from_usize(plaintext.len()).unwrap();

        let compressed = seal_chunk(
            &index,
            &plaintext,
            BlobCompressionPolicy::default(),
            |_| None,
            ChunkKey::from_bytes([1; 32]),
            ObjectNonce::from_bytes([2; 24]),
        )
        .expect("seal compressed");
        assert_eq!(
            compressed.descriptor().compression(),
            BlobCompressionV1::Zstd
        );
        // Debug output must NEVER expose plaintext chunk DEK bytes.
        assert!(format!("{:?}", compressed.descriptor()).contains("[REDACTED]"));

        // Policy::Off MUST NOT reuse an existing Zstd-compressed chunk!
        let pt_hash = derive_content_hash(&plaintext);
        assert!(!is_dedup_candidate_allowed(
            BlobCompressionPolicy::Off,
            domain,
            pt_len,
            pt_hash,
            compressed.descriptor(),
        ));
        let off_sealed = seal_chunk(
            &index,
            &plaintext,
            BlobCompressionPolicy::Off,
            |_| Some(compressed.descriptor().clone()),
            ChunkKey::from_bytes([3; 32]),
            ObjectNonce::from_bytes([4; 24]),
        )
        .expect("seal off fresh");
        assert!(off_sealed.is_fresh());
        assert_eq!(
            off_sealed.descriptor().compression(),
            BlobCompressionV1::None
        );

        // Policy::Off MAY reuse an uncompressed chunk in the SAME domain with matching plaintext_hash,
        // NEVER across different domains, and NEVER on a mismatched plaintext_hash.
        assert!(is_dedup_candidate_allowed(
            BlobCompressionPolicy::Off,
            domain,
            pt_len,
            pt_hash,
            off_sealed.descriptor(),
        ));
        assert!(!is_dedup_candidate_allowed(
            BlobCompressionPolicy::default(),
            other_domain,
            pt_len,
            pt_hash,
            off_sealed.descriptor(),
        ));
        assert!(!is_dedup_candidate_allowed(
            BlobCompressionPolicy::default(),
            domain,
            pt_len,
            ContentHash::from_bytes([0xEE; 32]),
            off_sealed.descriptor(),
        ));

        // Reading succeeds with only the chunk descriptor + expected domain (no PhaseSecret needed),
        // and rejects tampered plaintext_hash.
        let (Some(obj), desc) = compressed.into_parts() else {
            panic!("expected fresh chunk");
        };
        let opened = open_chunk(domain, &desc, &obj).expect("open chunk");
        assert_eq!(opened.as_slice(), plaintext.as_slice());
        let bad_desc = ChunkDescriptor::new(
            desc.chunk_id(),
            desc.domain_id(),
            desc.encoding(),
            desc.key().clone(),
            ContentHash::from_bytes([0xFF; 32]),
        );
        assert_eq!(
            open_chunk(domain, &bad_desc, &obj),
            Err(KernelError::Core(
                protocol_core::CoreError::FingerprintMismatch
            ))
        );
    }

    #[test]
    fn open_chunk_header_binding_and_overlap_fail_closed() {
        let domain = AccessDomainId::from_bytes([0x11; 32]);
        let len64 = ChunkLogicalLen::try_from_u32(64).unwrap();
        let desc = ChunkDescriptor::new(
            BlobChunkId::from_bytes([1; 32]),
            domain,
            ChunkEncoding::none(len64),
            ChunkKey::from_bytes([2; 32]),
            ContentHash::from_bytes([3; 32]),
        );
        let header = CipherHeaderV1::new(
            CipherKind::DataChunk,
            domain,
            64,
            ObjectNonce::from_bytes([4; 24]),
        )
        .unwrap();
        assert!(verify_chunk_header_binding(domain, &desc, &header, 80).is_ok());
        assert!(verify_chunk_header_binding(domain, &desc, &header, 79).is_err());
        assert!(
            verify_chunk_header_binding(AccessDomainId::from_bytes([0x99; 32]), &desc, &header, 80)
                .is_err()
        );
        assert_eq!(
            compute_chunk_overlap(100, len64, 120, 150),
            Ok(Some((20, 50)))
        );
        assert_eq!(compute_chunk_overlap(100, len64, 200, 250), Ok(None));
        assert!(compute_chunk_overlap(u64::MAX - 10, len64, 0, 10).is_err());

        // Zstd with 0 encoded_length is rejected at construction and on wire.
        assert!(ChunkEncoding::compressed(len64, 0).is_err());
    }

    #[test]
    fn read_blob_range_rejects_domain_mismatch_and_open_manifest_branch_checks_all_uncompressed_symmetrically()
     {
        let domain_a = AccessDomainId::from_bytes([0x11; 32]);
        let domain_b = AccessDomainId::from_bytes([0x22; 32]);
        let phase_secret = PhaseSecret::from_bytes([0x55; 32]);
        let index_a = DomainIndexKey::derive_from_phase_secret(domain_a, &phase_secret);
        let plaintext = b"deterministic-blob-range-test-payload".to_vec();

        let sealed = seal_chunk(
            &index_a,
            &plaintext,
            BlobCompressionPolicy::Off,
            |_| None,
            ChunkKey::from_bytes([0x33; 32]),
            ObjectNonce::from_bytes([0x44; 24]),
        )
        .expect("seal uncompressed chunk");
        let (Some(chunk_obj), desc) = sealed.into_parts() else {
            panic!("expected fresh chunk");
        };
        let blob = BlobRef::new(domain_a, vec![desc.clone()]).expect("inline blob");

        // Same-domain read succeeds.
        let read_ok = read_blob_range(domain_a, &blob, 0, plaintext.len() as u64, |cid| {
            (cid == chunk_obj.id()).then(|| chunk_obj.clone())
        })
        .expect("same-domain read");
        assert_eq!(read_ok, plaintext);

        // Cross-domain read MUST fail closed before fetching any chunk.
        let cross_err = read_blob_range(domain_b, &blob, 0, plaintext.len() as u64, |_| {
            panic!("cross-domain read_blob_range must fail before fetching chunks")
        });
        assert_eq!(
            cross_err,
            Err(KernelError::Core(
                protocol_core::CoreError::AeadDecryptFailed
            ))
        );

        // Symmetric all_uncompressed check: a ManifestBranchRef claiming `all_uncompressed = false`
        // for a Leaf whose chunks are actually all uncompressed MUST be rejected.
        let leaf_node = ManifestBranchNodeV1::Leaf(vec![desc]);
        let (branch_obj, valid_ref) = seal_manifest_branch(
            domain_a,
            &leaf_node,
            ChunkKey::from_bytes([0x66; 32]),
            ObjectNonce::from_bytes([0x77; 24]),
        )
        .expect("seal leaf");
        assert!(valid_ref.all_uncompressed());
        let lying_false_ref = ManifestBranchRef::new(
            valid_ref.chunk_id(),
            valid_ref.domain_id(),
            valid_ref.height(),
            valid_ref.encoded_length(),
            valid_ref.subtree_logical_length(),
            valid_ref.subtree_physical_length(),
            false,
            valid_ref.key().clone(),
        )
        .expect("build ref");
        assert_eq!(
            open_manifest_branch(domain_a, &lying_false_ref, &branch_obj),
            Err(KernelError::InvalidBlobRange)
        );
    }
}
