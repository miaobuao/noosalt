//! L1 `Blob` primitive with OpenZFS-style `LSIZE / PSIZE` separation, transparent Zstd chunk
//! compression, `Off` dedup isolation, and 5-step AEAD-before-decompress `open_chunk`.

use protocol_core::{
    AccessDomainId, AeadBox, BlobChunkId, BlobCompressionPolicy, BlobCompressionV1,
    ChunkFingerprint, DecodeError, Decoder, DomainControlId, DomainIndexKey, Encoder,
    MAX_CHUNK_BYTES, ObjectNonce, SchemaVersion, SymmetricKey, WireValue, aead_decrypt,
    aead_encrypt, compress_blob_chunk, decompress_blob_chunk_exact, derive_content_hash,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::KernelError;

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
    pub kind: CipherKind,
    pub domain_id: AccessDomainId,
    pub encoded_length: u64,
    pub nonce: ObjectNonce,
}

impl CipherHeaderV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.encoded_length.checked_add(16).is_none() {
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
        let header = Self {
            kind: CipherKind::decode(decoder)?,
            domain_id: AccessDomainId::decode(decoder)?,
            encoded_length: decoder.unsigned()?,
            nonce: ObjectNonce::decode(decoder)?,
        };
        header.validate()?;
        Ok(header)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CipherObjectV1 {
    pub header: CipherHeaderV1,
    pub ciphertext: Vec<u8>,
}

impl CipherObjectV1 {
    pub fn id(&self) -> BlobChunkId {
        let bytes = self.to_canonical_bytes();
        let hash = derive_content_hash(&bytes);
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
        let ciphertext = decoder.bounded_bytes(5 * 1024 * 1024)?;
        let expected_ct_len = header
            .encoded_length
            .checked_add(16)
            .ok_or(DecodeError::InvalidValue)?;
        if ciphertext.len() as u64 != expected_ct_len {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { header, ciphertext })
    }
}

/// Private chunk descriptor stored inside encrypted `BlobRef` / `ManifestNode::Leaf`.
/// Separates `logical_length` (LSIZE) from `encoded_length` (PSIZE), records self-describing codec tag,
/// and binds `index_phase` so every member with that phase secret derives the identical `DomainIndexKey`.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ChunkDescriptor {
    pub chunk_id: BlobChunkId,
    pub domain_id: AccessDomainId,
    pub encoded_length: u64,
    pub key: [u8; 32],
    pub fingerprint: ChunkFingerprint,
    pub logical_length: u64,
    pub compression: BlobCompressionV1,
    pub index_phase: DomainControlId,
}

impl Drop for ChunkDescriptor {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl ChunkDescriptor {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.logical_length == 0
            || self.logical_length > MAX_CHUNK_BYTES
            || self.encoded_length.checked_add(16).is_none()
            || (self.compression == BlobCompressionV1::None
                && self.encoded_length != self.logical_length)
        {
            return Err(KernelError::Core(
                protocol_core::CoreError::InvalidChunkLength,
            ));
        }
        Ok(())
    }
}

impl WireValue for ChunkDescriptor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(9);
        SchemaVersion.encode(encoder);
        self.chunk_id.encode(encoder);
        self.domain_id.encode(encoder);
        encoder.unsigned(self.encoded_length);
        encoder.bytes(&self.key);
        self.fingerprint.encode(encoder);
        encoder.unsigned(self.logical_length);
        self.compression.encode(encoder);
        self.index_phase.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        let desc = Self {
            chunk_id: BlobChunkId::decode(decoder)?,
            domain_id: AccessDomainId::decode(decoder)?,
            encoded_length: decoder.unsigned()?,
            key: decoder.fixed_bytes()?,
            fingerprint: ChunkFingerprint::decode(decoder)?,
            logical_length: decoder.unsigned()?,
            compression: BlobCompressionV1::decode(decoder)?,
            index_phase: DomainControlId::decode(decoder)?,
        };
        if desc.validate().is_err() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(desc)
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlobRef {
    pub domain: AccessDomainId,
    pub total_logical_length: u64,
    pub total_physical_length: u64,
    pub chunks: Vec<ChunkDescriptor>,
}

impl BlobRef {
    pub fn validate(&self) -> Result<(), KernelError> {
        let mut sum_logical: u64 = 0;
        let mut sum_physical: u64 = 0;
        for chunk in &self.chunks {
            chunk.validate()?;
            if chunk.domain_id != self.domain {
                return Err(KernelError::CrossDomainBlobForbidden);
            }
            sum_logical = sum_logical
                .checked_add(chunk.logical_length)
                .ok_or(KernelError::InvalidBlobRange)?;
            sum_physical = sum_physical
                .checked_add(chunk.encoded_length.saturating_add(16))
                .ok_or(KernelError::InvalidBlobRange)?;
        }
        if sum_logical != self.total_logical_length || sum_physical != self.total_physical_length {
            return Err(KernelError::InvalidBlobRange);
        }
        Ok(())
    }

    pub fn chunk_ids(&self) -> Vec<BlobChunkId> {
        self.chunks.iter().map(|c| c.chunk_id).collect()
    }
}

impl WireValue for BlobRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        encoder.unsigned(self.total_logical_length);
        encoder.unsigned(self.total_physical_length);
        encoder.array(self.chunks.len() as u64);
        for chunk in &self.chunks {
            chunk.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let total_logical_length = decoder.unsigned()?;
        let total_physical_length = decoder.unsigned()?;
        let count = decoder.bounded_array_len_max(16_384)?;
        let mut chunks = Vec::new();
        for _ in 0..count {
            chunks.push(ChunkDescriptor::decode(decoder)?);
        }
        let blob = Self {
            domain,
            total_logical_length,
            total_physical_length,
            chunks,
        };
        if blob.validate().is_err() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(blob)
    }
}

pub struct SealedChunk {
    /// `None` when an eligible deduplicated chunk was reused.
    pub new_object: Option<CipherObjectV1>,
    pub descriptor: ChunkDescriptor,
}

/// Evaluates whether an existing deduplicated `ChunkDescriptor` may be reused under `policy`,
/// `index_domain`, `index_phase`, and `logical_length`.
/// Enforces domain isolation, phase isolation, exact logical length match, and `Off` dedup isolation.
pub fn is_dedup_candidate_allowed(
    policy: BlobCompressionPolicy,
    index_domain: AccessDomainId,
    index_phase: DomainControlId,
    logical_length: u64,
    existing: &ChunkDescriptor,
) -> bool {
    if existing.domain_id != index_domain
        || existing.index_phase != index_phase
        || existing.logical_length != logical_length
    {
        return false;
    }
    match policy {
        BlobCompressionPolicy::Off => existing.compression == BlobCompressionV1::None,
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
    descriptor.validate()?;
    if header.kind != CipherKind::DataChunk
        || header.domain_id != descriptor.domain_id
        || descriptor.domain_id != index_domain
        || header.encoded_length != descriptor.encoded_length
    {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }
    let expected_ct = descriptor
        .encoded_length
        .checked_add(16)
        .ok_or(KernelError::Core(
            protocol_core::CoreError::InvalidChunkLength,
        ))?;
    if ciphertext_len as u64 != expected_ct {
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
    logical_length: u64,
    req_start: u64,
    req_end: u64,
) -> Result<Option<(usize, usize)>, KernelError> {
    if logical_length == 0 || logical_length > MAX_CHUNK_BYTES {
        return Err(KernelError::InvalidBlobRange);
    }
    let chunk_end = chunk_start
        .checked_add(logical_length)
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
    index_phase: DomainControlId,
    plaintext: &[u8],
    policy: BlobCompressionPolicy,
    dedup_lookup: F,
    dek_bytes: [u8; 32],
    nonce: ObjectNonce,
) -> Result<SealedChunk, KernelError>
where
    F: FnOnce(ChunkFingerprint) -> Option<ChunkDescriptor>,
{
    let logical_length = plaintext.len() as u64;
    if logical_length == 0 || logical_length > MAX_CHUNK_BYTES {
        return Err(KernelError::Core(
            protocol_core::CoreError::InvalidChunkLength,
        ));
    }
    let fingerprint = index.fingerprint(plaintext);

    // Check plaintext fingerprint dedup, enforcing LayeredKernel Off dedup isolation
    // AND phase isolation (`existing.index_phase == index_phase`)!
    if let Some(existing) = dedup_lookup(fingerprint)
        && is_dedup_candidate_allowed(
            policy,
            index.domain(),
            index_phase,
            logical_length,
            &existing,
        )
    {
        return Ok(SealedChunk {
            new_object: None,
            descriptor: existing,
        });
    }

    let (compression, encoded) = compress_blob_chunk(plaintext, policy);
    let encoded_length = encoded.len() as u64;
    let header = CipherHeaderV1 {
        kind: CipherKind::DataChunk,
        domain_id: index.domain(),
        encoded_length,
        nonce,
    };
    let aad = header.to_canonical_bytes();
    let sym_key = SymmetricKey::from_bytes(dek_bytes);
    let boxed = aead_encrypt(&sym_key, nonce, &aad, &encoded)?;
    let object = CipherObjectV1 {
        header,
        ciphertext: boxed.ciphertext,
    };
    let chunk_id = object.id();
    let descriptor = ChunkDescriptor {
        chunk_id,
        domain_id: index.domain(),
        encoded_length,
        key: dek_bytes,
        fingerprint,
        logical_length,
        compression,
        index_phase,
    };
    Ok(SealedChunk {
        new_object: Some(object),
        descriptor,
    })
}

/// 5-step fail-closed chunk read pipeline:
/// 1. Binding & header validation;
/// 2. XChaCha20-Poly1305 AEAD verification & decryption strictly BEFORE `zstd-sys`;
/// 3. Exact-length `None` or bounded single-frame `Zstd` (`window_log <= 22`, zero trailing bytes);
/// 4. Keyed BLAKE3 `ChunkFingerprint` verification on uncompressed plaintext.
pub fn open_chunk(
    index: &DomainIndexKey,
    descriptor: &ChunkDescriptor,
    object: &CipherObjectV1,
) -> Result<Zeroizing<Vec<u8>>, KernelError> {
    // Step 1: Header & binding verification strictly BEFORE touching AEAD or zstd-sys
    verify_chunk_header_binding(
        index.domain(),
        descriptor,
        &object.header,
        object.ciphertext.len(),
    )?;
    if object.id() != descriptor.chunk_id {
        return Err(KernelError::Core(
            protocol_core::CoreError::AeadDecryptFailed,
        ));
    }

    // Step 2: AEAD verify & decrypt strictly BEFORE touching zstd-sys
    let aad = object.header.to_canonical_bytes();
    let sym_key = SymmetricKey::from_bytes(descriptor.key);
    let opened = aead_decrypt(
        &sym_key,
        &AeadBox {
            nonce: object.header.nonce,
            ciphertext: object.ciphertext.clone(),
        },
        &aad,
    )?;

    // Step 3/4: Fail-closed bounded single-frame decompression with exact logical_length check
    let plaintext =
        decompress_blob_chunk_exact(descriptor.compression, &opened, descriptor.logical_length)?;

    // Step 5: Verify K_index fingerprint over uncompressed plaintext
    if !index.verify(&plaintext, descriptor.fingerprint) {
        return Err(KernelError::Core(
            protocol_core::CoreError::FingerprintMismatch,
        ));
    }
    Ok(plaintext)
}

/// Reads an arbitrary logical byte range `[offset, offset + len)` by decrypting & decompressing
/// ONLY the intersecting FastCDC chunks, resolving each chunk's exact `DomainIndexKey` from its
/// recorded `chunk.index_phase`.
pub fn read_blob_range<F, I>(
    blob: &BlobRef,
    offset: u64,
    len: u64,
    mut index_for_phase: I,
    mut fetch_chunk: F,
) -> Result<Vec<u8>, KernelError>
where
    F: FnMut(BlobChunkId) -> Option<CipherObjectV1>,
    I: FnMut(DomainControlId) -> Option<DomainIndexKey>,
{
    blob.validate()?;
    let end = offset
        .checked_add(len)
        .ok_or(KernelError::InvalidBlobRange)?;
    if end > blob.total_logical_length {
        return Err(KernelError::InvalidBlobRange);
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cursor: u64 = 0;
    for chunk in &blob.chunks {
        let chunk_start = cursor;
        let chunk_end = chunk_start
            .checked_add(chunk.logical_length)
            .ok_or(KernelError::InvalidBlobRange)?;
        cursor = chunk_end;

        if let Some((sel_start, sel_end)) =
            compute_chunk_overlap(chunk_start, chunk.logical_length, offset, end)?
        {
            let index =
                index_for_phase(chunk.index_phase).ok_or(KernelError::MissingPhaseSecret)?;
            let obj = fetch_chunk(chunk.chunk_id).ok_or(KernelError::MissingBlobChunk)?;
            let plain = open_chunk(&index, chunk, &obj)?;
            let slice = plain
                .get(sel_start..sel_end)
                .ok_or(KernelError::InvalidBlobRange)?;
            out.extend_from_slice(slice);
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
        let phase_a = DomainControlId::from_bytes([0xAA; 32]);
        let phase_b = DomainControlId::from_bytes([0xBB; 32]);
        let phase_secret = PhaseSecret::from_bytes([0x55; 32]);
        let index = DomainIndexKey::derive_from_phase_secret(domain, &phase_secret);
        let plaintext = vec![b'A'; 4096];

        let compressed = seal_chunk(
            &index,
            phase_a,
            &plaintext,
            BlobCompressionPolicy::default(),
            |_| None,
            [1; 32],
            ObjectNonce::from_bytes([2; 24]),
        )
        .expect("seal compressed");
        assert_eq!(compressed.descriptor.compression, BlobCompressionV1::Zstd);

        // Policy::Off MUST NOT reuse an existing Zstd-compressed chunk!
        assert!(!is_dedup_candidate_allowed(
            BlobCompressionPolicy::Off,
            domain,
            phase_a,
            plaintext.len() as u64,
            &compressed.descriptor,
        ));
        let off_sealed = seal_chunk(
            &index,
            phase_a,
            &plaintext,
            BlobCompressionPolicy::Off,
            |_| Some(compressed.descriptor.clone()),
            [3; 32],
            ObjectNonce::from_bytes([4; 24]),
        )
        .expect("seal off fresh");
        assert!(off_sealed.new_object.is_some());
        assert_eq!(off_sealed.descriptor.compression, BlobCompressionV1::None);

        // Policy::Off MAY reuse an uncompressed chunk in the SAME domain & phase,
        // but NEVER across different domains or phases.
        assert!(is_dedup_candidate_allowed(
            BlobCompressionPolicy::Off,
            domain,
            phase_a,
            plaintext.len() as u64,
            &off_sealed.descriptor,
        ));
        assert!(!is_dedup_candidate_allowed(
            BlobCompressionPolicy::default(),
            other_domain,
            phase_a,
            plaintext.len() as u64,
            &off_sealed.descriptor,
        ));
        assert!(!is_dedup_candidate_allowed(
            BlobCompressionPolicy::default(),
            domain,
            phase_b,
            plaintext.len() as u64,
            &off_sealed.descriptor,
        ));
    }

    #[test]
    fn open_chunk_header_binding_and_overlap_fail_closed() {
        let domain = AccessDomainId::from_bytes([0x11; 32]);
        let phase = DomainControlId::from_bytes([0xAA; 32]);
        let desc = ChunkDescriptor {
            chunk_id: BlobChunkId::from_bytes([1; 32]),
            domain_id: domain,
            encoded_length: 64,
            key: [2; 32],
            fingerprint: ChunkFingerprint::from_bytes([3; 32]),
            logical_length: 64,
            compression: BlobCompressionV1::None,
            index_phase: phase,
        };
        let header = CipherHeaderV1 {
            kind: CipherKind::DataChunk,
            domain_id: domain,
            encoded_length: 64,
            nonce: ObjectNonce::from_bytes([4; 24]),
        };
        assert!(verify_chunk_header_binding(domain, &desc, &header, 80).is_ok());
        assert!(verify_chunk_header_binding(domain, &desc, &header, 79).is_err());
        assert!(
            verify_chunk_header_binding(AccessDomainId::from_bytes([0x99; 32]), &desc, &header, 80)
                .is_err()
        );
        assert_eq!(compute_chunk_overlap(100, 64, 120, 150), Ok(Some((20, 50))));
        assert_eq!(compute_chunk_overlap(100, 64, 200, 250), Ok(None));
        assert!(compute_chunk_overlap(u64::MAX - 10, 64, 0, 10).is_err());
    }
}
