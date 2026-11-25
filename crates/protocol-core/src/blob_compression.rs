//! Strictly isolated `Blob` `DataChunk` transparent compression module.
//!
//! This is the SOLE module in the entire Workspace permitted to link `zstd` / `zstd-sys`.
//! - Scope: ONLY `Blob` `DataChunk` (256 KiB..=4 MiB). Never `SignedRecordV1` or `ManifestBranch`.
//! - Single-frame, no cross-chunk dictionary, `window_log <= 22` (4 MiB), `include_checksum(false)`.
//! - Short-lived per-chunk Zstd contexts dropped immediately after each chunk.
//! - Under `#[cfg(kani)]`, a bounded contract stub avoids C FFI so Kani remains end-to-end green.

use std::borrow::Cow;
#[cfg(not(kani))]
use std::io::{Read, Write};

use zeroize::Zeroizing;

use crate::cbor::{Decoder, Encoder, WireValue};
use crate::error::{CoreError, DecodeError};

pub const MAX_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
pub const BLOB_ZSTD_MAX_WINDOW_LOG: u32 = 22;
pub const BLOB_MIN_COMPRESS_BYTES: usize = 4 * 1024;
pub const BLOB_PROBE_THRESHOLD_BYTES: usize = 64 * 1024;
pub const BLOB_PROBE_SLICE_BYTES: usize = 8 * 1024;
pub const BLOB_PROBE_MAX_RATIO_PERCENT: usize = 92;
pub const BLOB_MIN_SAVINGS_BYTES: usize = 1024;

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
            Self::Fast => 1,
            Self::Balanced => 3,
            Self::High => 9,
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
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), level)
        .map_err(|_| CoreError::CompressionFailed)?;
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
    let Ok(compressed) =
        compress_zstd_single_frame(&probe, BlobCompressionPreset::Fast.zstd_level())
    else {
        return false;
    };
    let compressed = Zeroizing::new(compressed);
    compressed.len().saturating_mul(100) <= probe.len().saturating_mul(BLOB_PROBE_MAX_RATIO_PERCENT)
}

/// Transparently compresses a single `Blob` `DataChunk` before AEAD encryption.
pub fn compress_blob_chunk(
    raw: &[u8],
    policy: BlobCompressionPolicy,
) -> (BlobCompressionV1, Cow<'_, [u8]>) {
    let preset = match policy {
        BlobCompressionPolicy::Off => return (BlobCompressionV1::None, Cow::Borrowed(raw)),
        BlobCompressionPolicy::Auto(preset) => preset,
    };
    if raw.len() < BLOB_MIN_COMPRESS_BYTES {
        return (BlobCompressionV1::None, Cow::Borrowed(raw));
    }
    if raw.len() >= BLOB_PROBE_THRESHOLD_BYTES && !early_abort_probe_passes(raw) {
        return (BlobCompressionV1::None, Cow::Borrowed(raw));
    }
    let Ok(compressed) = compress_zstd_single_frame(raw, preset.zstd_level()) else {
        return (BlobCompressionV1::None, Cow::Borrowed(raw));
    };
    let saves_enough = compressed.len().saturating_mul(8) <= raw.len().saturating_mul(7)
        && raw.len().saturating_sub(compressed.len()) >= BLOB_MIN_SAVINGS_BYTES;
    if saves_enough {
        (BlobCompressionV1::Zstd, Cow::Owned(compressed))
    } else {
        let _drop_zeroized = Zeroizing::new(compressed);
        (BlobCompressionV1::None, Cow::Borrowed(raw))
    }
}

/// Fail-closed bounded single-frame decompression after AEAD verification.
/// Guarantees returned plaintext length EXACTLY equals `logical_length`.
#[cfg(not(kani))]
pub fn decompress_blob_chunk_exact(
    codec: BlobCompressionV1,
    encoded: &[u8],
    logical_length: u64,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if logical_length == 0 || logical_length > MAX_CHUNK_BYTES {
        return Err(CoreError::InvalidChunkLength);
    }
    let expected_len =
        usize::try_from(logical_length).map_err(|_| CoreError::InvalidChunkLength)?;
    match codec {
        BlobCompressionV1::None => {
            if encoded.len() != expected_len {
                return Err(CoreError::DecompressedLengthMismatch);
            }
            Ok(Zeroizing::new(encoded.to_vec()))
        }
        BlobCompressionV1::Zstd => {
            if encoded.is_empty() {
                return Err(CoreError::DecompressionFailed);
            }
            let mut decoder = zstd::stream::read::Decoder::with_buffer(encoded)
                .map_err(|_| CoreError::DecompressionFailed)?
                .single_frame();
            decoder
                .window_log_max(BLOB_ZSTD_MAX_WINDOW_LOG)
                .map_err(|_| CoreError::DecompressionFailed)?;

            let limit_plus_one = logical_length
                .checked_add(1)
                .ok_or(CoreError::InvalidChunkLength)?;
            let mut out = Zeroizing::new(Vec::new());
            let mut buf = Zeroizing::new([0u8; 8192]);
            {
                let mut limited = (&mut decoder).take(limit_plus_one);
                loop {
                    match limited.read(&mut *buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let next = out.len().saturating_add(n);
                            if next > expected_len {
                                return Err(CoreError::DecompressedLengthMismatch);
                            }
                            out.try_reserve(n)
                                .map_err(|_| CoreError::DecompressionFailed)?;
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
    }
}

#[cfg(kani)]
pub fn decompress_blob_chunk_exact(
    codec: BlobCompressionV1,
    encoded: &[u8],
    logical_length: u64,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if logical_length == 0 || logical_length > MAX_CHUNK_BYTES {
        return Err(CoreError::InvalidChunkLength);
    }
    let expected_len =
        usize::try_from(logical_length).map_err(|_| CoreError::InvalidChunkLength)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_compression_presets_roundtrip_and_early_abort_and_zip_bomb_guard() {
        let compressible = b"noosalt structured document payload line\n".repeat(4000);
        for preset in [
            BlobCompressionPreset::Fast,
            BlobCompressionPreset::Balanced,
            BlobCompressionPreset::High,
        ] {
            let (codec, encoded) =
                compress_blob_chunk(&compressible, BlobCompressionPolicy::Auto(preset));
            assert_eq!(codec, BlobCompressionV1::Zstd);
            assert!(encoded.len() * 8 <= compressible.len() * 7);
            let restored = decompress_blob_chunk_exact(codec, &encoded, compressible.len() as u64)
                .expect("decompress");
            assert_eq!(restored.as_slice(), compressible.as_slice());

            // Zip bomb (declared smaller logical_length) rejected fail-closed.
            assert_eq!(
                decompress_blob_chunk_exact(codec, &encoded, (compressible.len() - 1) as u64),
                Err(CoreError::DecompressedLengthMismatch)
            );
            // Trailing garbage rejected fail-closed.
            let mut trailing = encoded.to_vec();
            trailing.extend_from_slice(b"junk");
            assert_eq!(
                decompress_blob_chunk_exact(codec, &trailing, compressible.len() as u64),
                Err(CoreError::TrailingCompressedBytes)
            );
        }

        // Policy::Off forces None even on highly compressible input.
        let (codec, encoded) = compress_blob_chunk(&compressible, BlobCompressionPolicy::Off);
        assert_eq!(codec, BlobCompressionV1::None);
        assert_eq!(encoded.as_ref(), compressible.as_slice());

        // Incompressible 128 KiB random data trips L1 Early Abort -> None.
        let mut random = vec![0u8; 128 * 1024];
        blake3::Hasher::new()
            .update(b"incompressible")
            .finalize_xof()
            .fill(&mut random);
        let (codec, encoded) = compress_blob_chunk(&random, BlobCompressionPolicy::default());
        assert_eq!(codec, BlobCompressionV1::None);
        assert_eq!(encoded.as_ref(), random.as_slice());

        // Unknown codec tags fail closed.
        assert_eq!(
            BlobCompressionV1::from_tag(2),
            Err(CoreError::UnsupportedCompressionCodec(2))
        );
    }
}
