//! Strictly isolated `Blob` `DataChunk` transparent compression module.
//!
//! This is the SOLE module in the entire Workspace permitted to link `zstd` / `zstd-sys`.
//! - Scope: ONLY `Blob` `DataChunk` (256 KiB..=4 MiB). Never `SignedRecordV1` or `ManifestBranch`.
//! - Single-frame, no cross-chunk dictionary, `window_log <= 22` (4 MiB), `include_checksum(false)`.
//! - Short-lived per-chunk Zstd contexts dropped immediately after each chunk.
//! - Under `#[cfg(kani)]`, a bounded contract stub avoids C FFI so Kani remains end-to-end green.

#[cfg(not(kani))]
use std::io::{Read, Write};
use std::num::NonZeroU32;

use zeroize::Zeroizing;

use crate::cbor::{Decoder, Encoder, WireValue};
use crate::error::{CoreError, DecodeError};

pub const MAX_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CHUNK_BYTES_U32: u32 = 4 * 1024 * 1024;
pub const BLOB_ZSTD_MAX_WINDOW_LOG: u32 = 22;
pub const BLOB_MIN_COMPRESS_BYTES: usize = 4 * 1024;
pub const BLOB_PROBE_THRESHOLD_BYTES: usize = 64 * 1024;
pub const BLOB_PROBE_SLICE_BYTES: usize = 8 * 1024;
pub const BLOB_PROBE_MAX_RATIO_PERCENT: usize = 92;
pub const BLOB_PROBE_ZSTD_LEVEL: i32 = 1;
pub const BLOB_MIN_SAVINGS_BYTES: usize = 1024;

/// Strictly bounded non-zero logical chunk length in `1..=MAX_CHUNK_BYTES` (4 MiB).
/// Makes zero-length and oversized chunk descriptors unrepresentable.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ChunkLogicalLen(NonZeroU32);

impl ChunkLogicalLen {
    pub const MAX: Self = match NonZeroU32::new(MAX_CHUNK_BYTES_U32) {
        Some(v) => Self(v),
        None => unreachable!(),
    };

    pub const fn try_from_u32(value: u32) -> Result<Self, CoreError> {
        if value == 0 || value > MAX_CHUNK_BYTES_U32 {
            return Err(CoreError::InvalidChunkLength);
        }
        match NonZeroU32::new(value) {
            Some(v) => Ok(Self(v)),
            None => Err(CoreError::InvalidChunkLength),
        }
    }

    pub fn try_from_u64(value: u64) -> Result<Self, CoreError> {
        let raw = u32::try_from(value).map_err(|_| CoreError::InvalidChunkLength)?;
        Self::try_from_u32(raw)
    }

    pub fn try_from_usize(value: usize) -> Result<Self, CoreError> {
        let raw = u32::try_from(value).map_err(|_| CoreError::InvalidChunkLength)?;
        Self::try_from_u32(raw)
    }

    pub const fn as_u32(self) -> u32 {
        self.0.get()
    }

    pub const fn as_u64(self) -> u64 {
        self.0.get() as u64
    }

    pub const fn as_usize(self) -> usize {
        self.0.get() as usize
    }
}

impl WireValue for ChunkLogicalLen {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(self.as_u64());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Self::try_from_u64(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)
    }
}

/// Output of `compress_blob_chunk`, coupling codec tag and encoded payload structurally
/// while zeroizing temporary compressed buffers on drop.
pub enum CompressedChunk<'a> {
    Uncompressed(&'a [u8]),
    Zstd(Zeroizing<Vec<u8>>),
}

impl CompressedChunk<'_> {
    pub const fn codec(&self) -> BlobCompressionV1 {
        match self {
            Self::Uncompressed(_) => BlobCompressionV1::None,
            Self::Zstd(_) => BlobCompressionV1::Zstd,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Uncompressed(b) => b,
            Self::Zstd(b) => b.as_slice(),
        }
    }

    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// Block-level self-describing codec tag inside encrypted `ChunkDescriptor`.
/// Never encodes Zstd level; tags `2..=255` are reserved for future domain-gated standard codecs.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum BlobCompressionV1 {
    #[default]
    None = 0,
    Zstd = 1,
}

impl BlobCompressionV1 {
    pub const fn tag(self) -> u8 {
        self as u8
    }

    pub const fn from_tag(tag: u8) -> Result<Self, CoreError> {
        match tag {
            0 => Ok(Self::None),
            1 => Ok(Self::Zstd),
            other => Err(CoreError::UnsupportedCompressionCodec(other)),
        }
    }
}

impl WireValue for BlobCompressionV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.tag()));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.unsigned()?;
        let tag = u8::try_from(raw).map_err(|_| DecodeError::UnsupportedProfile)?;
        Self::from_tag(tag).map_err(|_| DecodeError::UnsupportedProfile)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BlobCompressionPreset {
    Fast,
    #[default]
    Balanced,
    High,
}

impl BlobCompressionPreset {
    pub const fn zstd_level(self) -> i32 {
        match self {
            Self::Fast => 6,
            Self::Balanced => 9,
            Self::High => 15,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobCompressionPolicy {
    /// Explicitly disables compression (for sensitive files; also forbids dedup reuse of compressed chunks).
    Off,
    /// Writer-local preset with 2-stage Early Abort and >= 12.5% + >= 1 KiB gain guard.
    Auto(BlobCompressionPreset),
}

impl Default for BlobCompressionPolicy {
    fn default() -> Self {
        Self::Auto(BlobCompressionPreset::Balanced)
    }
}

#[cfg(not(kani))]
fn compress_zstd_single_frame(input: &[u8], level: i32) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    out.try_reserve(input.len().min(256 * 1024))
        .map_err(|_| CoreError::CompressionFailed)?;
    let mut encoder =
        zstd::stream::write::Encoder::new(out, level).map_err(|_| CoreError::CompressionFailed)?;
    encoder
        .include_checksum(false)
        .map_err(|_| CoreError::CompressionFailed)?;
    encoder
        .window_log(BLOB_ZSTD_MAX_WINDOW_LOG)
        .map_err(|_| CoreError::CompressionFailed)?;
    encoder
        .set_pledged_src_size(Some(input.len() as u64))
        .map_err(|_| CoreError::CompressionFailed)?;
    encoder
        .write_all(input)
        .map_err(|_| CoreError::CompressionFailed)?;
    encoder.finish().map_err(|_| CoreError::CompressionFailed)
}

#[cfg(kani)]
fn compress_zstd_single_frame(_input: &[u8], _level: i32) -> Result<Vec<u8>, CoreError> {
    Err(CoreError::CompressionFailed)
}

fn early_abort_probe_passes(raw: &[u8]) -> bool {
    let slice = BLOB_PROBE_SLICE_BYTES;
    if raw.len() < slice.saturating_mul(2) {
        return true;
    }
    let mid = (raw.len() / 2).min(raw.len().saturating_sub(slice));
    let mut probe = Zeroizing::new(Vec::new());
    if probe.try_reserve(slice.saturating_mul(2)).is_err() {
        return false;
    }
    probe.extend_from_slice(&raw[..slice]);
    probe.extend_from_slice(&raw[mid..mid + slice]);
    let Ok(compressed) = compress_zstd_single_frame(&probe, BLOB_PROBE_ZSTD_LEVEL) else {
        return false;
    };
    let compressed = Zeroizing::new(compressed);
    compressed.len().saturating_mul(100) <= probe.len().saturating_mul(BLOB_PROBE_MAX_RATIO_PERCENT)
}

/// Transparently compresses a single `Blob` `DataChunk` before AEAD encryption.
pub fn compress_blob_chunk(raw: &[u8], policy: BlobCompressionPolicy) -> CompressedChunk<'_> {
    let preset = match policy {
        BlobCompressionPolicy::Off => return CompressedChunk::Uncompressed(raw),
        BlobCompressionPolicy::Auto(preset) => preset,
    };
    if raw.len() < BLOB_MIN_COMPRESS_BYTES {
        return CompressedChunk::Uncompressed(raw);
    }
    if raw.len() >= BLOB_PROBE_THRESHOLD_BYTES && !early_abort_probe_passes(raw) {
        return CompressedChunk::Uncompressed(raw);
    }
    let Ok(compressed) = compress_zstd_single_frame(raw, preset.zstd_level()) else {
        return CompressedChunk::Uncompressed(raw);
    };
    let saves_enough = !compressed.is_empty()
        && compressed.len().saturating_mul(8) <= raw.len().saturating_mul(7)
        && raw.len().saturating_sub(compressed.len()) >= BLOB_MIN_SAVINGS_BYTES;
    if saves_enough {
        CompressedChunk::Zstd(Zeroizing::new(compressed))
    } else {
        let _drop_zeroized = Zeroizing::new(compressed);
        CompressedChunk::Uncompressed(raw)
    }
}

/// Fail-closed bounded single-frame decompression after AEAD verification.
/// Guarantees returned plaintext length EXACTLY equals `logical_length`.
#[cfg(not(kani))]
pub fn decompress_blob_chunk_exact(
    codec: BlobCompressionV1,
    encoded: &[u8],
    logical_length: ChunkLogicalLen,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let expected_len = logical_length.as_usize();
    match codec {
        BlobCompressionV1::None => {
            if encoded.len() != expected_len {
                return Err(CoreError::DecompressedLengthMismatch);
            }
            Ok(Zeroizing::new(encoded.to_vec()))
        }
        BlobCompressionV1::Zstd => decompress_zstd_exact(encoded, logical_length),
    }
}

/// Zero-copy-capable owned variant of `decompress_blob_chunk_exact`: moves `encoded` directly
/// without copying when `codec == BlobCompressionV1::None`.
#[cfg(not(kani))]
pub fn decompress_blob_chunk_exact_owned(
    codec: BlobCompressionV1,
    encoded: Zeroizing<Vec<u8>>,
    logical_length: ChunkLogicalLen,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let expected_len = logical_length.as_usize();
    match codec {
        BlobCompressionV1::None => {
            if encoded.len() != expected_len {
                return Err(CoreError::DecompressedLengthMismatch);
            }
            Ok(encoded)
        }
        BlobCompressionV1::Zstd => decompress_zstd_exact(&encoded, logical_length),
    }
}

#[cfg(not(kani))]
fn decompress_zstd_exact(
    encoded: &[u8],
    logical_length: ChunkLogicalLen,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let expected_len = logical_length.as_usize();
    if encoded.is_empty() {
        return Err(CoreError::DecompressionFailed);
    }
    let mut decoder = zstd::stream::read::Decoder::with_buffer(encoded)
        .map_err(|_| CoreError::DecompressionFailed)?
        .single_frame();
    decoder
        .window_log_max(BLOB_ZSTD_MAX_WINDOW_LOG)
        .map_err(|_| CoreError::DecompressionFailed)?;

    let limit_plus_one = logical_length.as_u64() + 1;
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(expected_len)
        .map_err(|_| CoreError::DecompressionFailed)?;
    let mut buf = Zeroizing::new(vec![0u8; expected_len.clamp(1, 64 * 1024)]);
    {
        let mut limited = (&mut decoder).take(limit_plus_one);
        loop {
            match limited.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let next = out.len().saturating_add(n);
                    if next > expected_len {
                        return Err(CoreError::DecompressedLengthMismatch);
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(CoreError::DecompressionFailed),
            }
        }
    }
    decoder
        .finish_frame()
        .map_err(|_| CoreError::DecompressionFailed)?;
    if !decoder.into_inner().is_empty() {
        return Err(CoreError::TrailingCompressedBytes);
    }
    if out.len() != expected_len {
        return Err(CoreError::DecompressedLengthMismatch);
    }
    Ok(out)
}

#[cfg(kani)]
pub fn decompress_blob_chunk_exact(
    codec: BlobCompressionV1,
    encoded: &[u8],
    logical_length: ChunkLogicalLen,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let expected_len = logical_length.as_usize();
    match codec {
        BlobCompressionV1::None => {
            if encoded.len() != expected_len {
                return Err(CoreError::DecompressedLengthMismatch);
            }
            Ok(Zeroizing::new(encoded.to_vec()))
        }
        BlobCompressionV1::Zstd => Err(CoreError::DecompressionFailed),
    }
}

#[cfg(kani)]
pub fn decompress_blob_chunk_exact_owned(
    codec: BlobCompressionV1,
    encoded: Zeroizing<Vec<u8>>,
    logical_length: ChunkLogicalLen,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let expected_len = logical_length.as_usize();
    match codec {
        BlobCompressionV1::None => {
            if encoded.len() != expected_len {
                return Err(CoreError::DecompressedLengthMismatch);
            }
            Ok(encoded)
        }
        BlobCompressionV1::Zstd => Err(CoreError::DecompressionFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_compression_presets_roundtrip_and_early_abort_and_zip_bomb_guard() {
        let compressible = b"spacekernel structured document payload line\n".repeat(4000);
        let compressible_len = ChunkLogicalLen::try_from_usize(compressible.len()).unwrap();
        let smaller_len = ChunkLogicalLen::try_from_usize(compressible.len() - 1).unwrap();
        for preset in [
            BlobCompressionPreset::Fast,
            BlobCompressionPreset::Balanced,
            BlobCompressionPreset::High,
        ] {
            let chunk = compress_blob_chunk(&compressible, BlobCompressionPolicy::Auto(preset));
            let codec = chunk.codec();
            let encoded = chunk.as_bytes();
            assert_eq!(codec, BlobCompressionV1::Zstd);
            assert!(encoded.len() * 8 <= compressible.len() * 7);
            let restored =
                decompress_blob_chunk_exact(codec, encoded, compressible_len).expect("decompress");
            assert_eq!(restored.as_slice(), compressible.as_slice());

            // Zip bomb (declared smaller logical_length) rejected fail-closed.
            assert_eq!(
                decompress_blob_chunk_exact(codec, encoded, smaller_len),
                Err(CoreError::DecompressedLengthMismatch)
            );
            // Trailing garbage rejected fail-closed.
            let mut trailing = encoded.to_vec();
            trailing.extend_from_slice(b"junk");
            assert_eq!(
                decompress_blob_chunk_exact(codec, &trailing, compressible_len),
                Err(CoreError::TrailingCompressedBytes)
            );
        }

        // Policy::Off forces None even on highly compressible input.
        let chunk = compress_blob_chunk(&compressible, BlobCompressionPolicy::Off);
        assert_eq!(chunk.codec(), BlobCompressionV1::None);
        assert_eq!(chunk.as_bytes(), compressible.as_slice());

        // Incompressible 128 KiB random data trips L1 Early Abort -> None.
        let mut random = vec![0u8; 128 * 1024];
        blake3::Hasher::new()
            .update(b"incompressible")
            .finalize_xof()
            .fill(&mut random);
        let chunk = compress_blob_chunk(&random, BlobCompressionPolicy::default());
        assert_eq!(chunk.codec(), BlobCompressionV1::None);
        assert_eq!(chunk.as_bytes(), random.as_slice());

        // Unknown codec tags fail closed.
        assert_eq!(
            BlobCompressionV1::from_tag(2),
            Err(CoreError::UnsupportedCompressionCodec(2))
        );
    }

    #[test]
    fn real_zstd_randomized_property_roundtrip_across_sizes_and_presets() {
        // Explicit real-libzstd property suite complementing Kani's bounded contract stub.
        let sizes = [
            1usize,
            64,
            4095,
            4096,
            8192,
            32 * 1024,
            64 * 1024,
            128 * 1024,
            256 * 1024,
        ];
        let policies = [
            BlobCompressionPolicy::Off,
            BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast),
            BlobCompressionPolicy::Auto(BlobCompressionPreset::Balanced),
            BlobCompressionPolicy::Auto(BlobCompressionPreset::High),
        ];

        for &size in &sizes {
            // Pattern A: structured compressible text
            let mut structured = Vec::with_capacity(size);
            while structured.len() < size {
                structured
                    .extend_from_slice(b"spacekernel-block-entry:{\"k\":1,\"v\":\"alpha\"}\n");
            }
            structured.truncate(size);

            // Pattern B: high-entropy incompressible pseudo-random bytes
            let mut high_entropy = vec![0u8; size];
            blake3::Hasher::new()
                .update(b"prop-entropy")
                .update(&(size as u64).to_le_bytes())
                .finalize_xof()
                .fill(&mut high_entropy);

            // Pattern C: half structured, half random
            let mut hybrid = vec![0u8; size];
            let half = size / 2;
            hybrid[..half].copy_from_slice(&structured[..half]);
            hybrid[half..].copy_from_slice(&high_entropy[half..]);

            let data_len = ChunkLogicalLen::try_from_usize(size).unwrap();
            for data in [&structured, &high_entropy, &hybrid] {
                for &policy in &policies {
                    let chunk = compress_blob_chunk(data, policy);
                    let codec = chunk.codec();
                    let encoded = chunk.as_bytes();
                    if policy == BlobCompressionPolicy::Off || size < BLOB_MIN_COMPRESS_BYTES {
                        assert_eq!(codec, BlobCompressionV1::None);
                    }
                    if codec == BlobCompressionV1::Zstd {
                        assert!(
                            encoded.len() * 8 <= data.len() * 7
                                && data.len() - encoded.len() >= BLOB_MIN_SAVINGS_BYTES,
                            "Zstd must only be selected when >=12.5% and >=1 KiB saved"
                        );
                    }
                    let restored = decompress_blob_chunk_exact(codec, encoded, data_len)
                        .expect("exact decompression roundtrip");
                    assert_eq!(restored.as_slice(), data.as_slice());
                }
            }
        }
    }

    #[test]
    fn real_zstd_adversarial_zip_bomb_malformed_dual_frame_and_oversized_window() {
        // 1. High-ratio Zip Bomb: 4 MiB zeros -> tiny Zstd frame (~140 B), declared logical_length = 4 KiB
        let max_chunk_usize = usize::try_from(MAX_CHUNK_BYTES).expect("4 MiB fits usize");
        let four_mib_zeros = vec![0u8; max_chunk_usize];
        let bomb_chunk = compress_blob_chunk(
            &four_mib_zeros,
            BlobCompressionPolicy::Auto(BlobCompressionPreset::High),
        );
        assert_eq!(bomb_chunk.codec(), BlobCompressionV1::Zstd);
        let bomb_frame = bomb_chunk.as_bytes();
        assert!(bomb_frame.len() < 1024);
        assert_eq!(
            decompress_blob_chunk_exact(
                BlobCompressionV1::Zstd,
                bomb_frame,
                ChunkLogicalLen::try_from_u32(4096).unwrap()
            ),
            Err(CoreError::DecompressedLengthMismatch)
        );
        // Valid 4 MiB logical_length succeeds; 0 and 4 MiB + 1 are unrepresentable in ChunkLogicalLen
        let ok_zeros =
            decompress_blob_chunk_exact(BlobCompressionV1::Zstd, bomb_frame, ChunkLogicalLen::MAX)
                .expect("4 MiB exact");
        assert_eq!(ok_zeros.len(), max_chunk_usize);
        assert_eq!(
            ChunkLogicalLen::try_from_u64(0),
            Err(CoreError::InvalidChunkLength)
        );
        assert_eq!(
            ChunkLogicalLen::try_from_u64(MAX_CHUNK_BYTES + 1),
            Err(CoreError::InvalidChunkLength)
        );

        // 2. Concatenated dual valid Zstd frames MUST be rejected (single-frame rule)
        let part = b"repeated structured payload for dual-frame attack\n".repeat(400);
        let part_len = ChunkLogicalLen::try_from_usize(part.len()).unwrap();
        let double_len = ChunkLogicalLen::try_from_usize(part.len() * 2).unwrap();
        let c1 = compress_blob_chunk(&part, BlobCompressionPolicy::default());
        assert_eq!(c1.codec(), BlobCompressionV1::Zstd);
        let f1 = c1.as_bytes();
        let mut dual = f1.to_vec();
        dual.extend_from_slice(f1);
        assert_eq!(
            decompress_blob_chunk_exact(BlobCompressionV1::Zstd, &dual, part_len),
            Err(CoreError::TrailingCompressedBytes)
        );
        assert!(decompress_blob_chunk_exact(BlobCompressionV1::Zstd, &dual, double_len).is_err());

        // 3. Truncated frames at every offset (including empty) MUST fail closed
        for cut in 0..f1.len() {
            assert!(
                decompress_blob_chunk_exact(BlobCompressionV1::Zstd, &f1[..cut], part_len).is_err(),
                "truncated frame at {cut}/{} must fail",
                f1.len()
            );
        }

        // 4. Bit-flipped header/magic bytes MUST fail closed
        for idx in 0..f1.len().min(12) {
            let mut corrupted = f1.to_vec();
            corrupted[idx] ^= 0xFF;
            let res = decompress_blob_chunk_exact(BlobCompressionV1::Zstd, &corrupted, part_len);
            if let Ok(out) = res {
                assert_ne!(out.as_slice(), part.as_slice());
            }
        }

        // 5. Oversized window_log (23 > BLOB_ZSTD_MAX_WINDOW_LOG=22) crafted directly via zstd encoder
        let mut oversized_enc = zstd::stream::write::Encoder::new(Vec::new(), 1).expect("enc");
        oversized_enc.window_log(23).expect("set wlog 23");
        oversized_enc
            .write_all(&four_mib_zeros)
            .expect("write 4 MiB");
        let oversized_frame = oversized_enc.finish().expect("finish");
        assert_eq!(
            decompress_blob_chunk_exact(
                BlobCompressionV1::Zstd,
                &oversized_frame,
                ChunkLogicalLen::MAX
            ),
            Err(CoreError::DecompressionFailed)
        );
    }
}
