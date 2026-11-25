//! Bounded, stateless RFC 8878 Zstandard compression and decompression helpers.

use std::borrow::Cow;
use std::io::{Read, Write};

use protocol_types::PayloadCompressionV1;
use zeroize::Zeroizing;

use crate::CryptoError;

pub const ZSTD_DEFAULT_LEVEL: i32 = 3;
/// 8 MiB maximum back-reference window ceiling (covers 4 MiB chunks & 5 MiB envelopes).
pub const ZSTD_MAX_WINDOW_LOG: u32 = 23;
pub const COMPRESSION_MIN_RAW_BYTES: usize = 256;
pub const COMPRESSION_MIN_SAVINGS_BYTES: usize = 64;
pub const COMPRESSION_MAX_RATIO_PERCENT: usize = 90;
pub const COMPRESSION_PROBE_THRESHOLD_BYTES: usize = 64 * 1024;
pub const COMPRESSION_PROBE_SLICE_BYTES: usize = 8 * 1024;
pub const COMPRESSION_PROBE_MAX_RATIO_PERCENT: usize = 95;

fn compress_zstd_bytes(input: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), ZSTD_DEFAULT_LEVEL)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    encoder
        .include_checksum(false)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    encoder
        .write_all(input)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    encoder.finish().map_err(|_| CryptoError::EncryptionFailed)
}

fn is_likely_compressible_large_payload(raw: &[u8]) -> bool {
    let slice_len = COMPRESSION_PROBE_SLICE_BYTES;
    if raw.len() < slice_len.saturating_mul(2) {
        return true;
    }
    let mid = (raw.len() / 2).min(raw.len().saturating_sub(slice_len));
    let mut probe = Zeroizing::new(Vec::new());
    if probe.try_reserve(slice_len.saturating_mul(2)).is_err() {
        return false;
    }
    probe.extend_from_slice(&raw[..slice_len]);
    probe.extend_from_slice(&raw[mid..mid + slice_len]);
    let Ok(probe_out) = compress_zstd_bytes(&probe) else {
        return false;
    };
    let probe_out = Zeroizing::new(probe_out);
    probe_out.len().saturating_mul(100)
        <= probe
            .len()
            .saturating_mul(COMPRESSION_PROBE_MAX_RATIO_PERCENT)
}

/// Statically evaluates whether Zstandard compression yields a net win according to `accept`,
/// transparently falling back to `PayloadCompressionV1::None` with a zero-copy borrow.
pub fn try_compress_payload<'a, F>(
    raw: &'a [u8],
    min_raw_bytes: usize,
    accept: F,
) -> (PayloadCompressionV1, Cow<'a, [u8]>)
where
    F: FnOnce(usize, usize) -> bool,
{
    if raw.len() < min_raw_bytes {
        return (PayloadCompressionV1::None, Cow::Borrowed(raw));
    }
    if raw.len() >= COMPRESSION_PROBE_THRESHOLD_BYTES && !is_likely_compressible_large_payload(raw)
    {
        return (PayloadCompressionV1::None, Cow::Borrowed(raw));
    }
    let Ok(compressed) = compress_zstd_bytes(raw) else {
        return (PayloadCompressionV1::None, Cow::Borrowed(raw));
    };
    if compressed.len() < raw.len() && accept(raw.len(), compressed.len()) {
        (PayloadCompressionV1::Zstd, Cow::Owned(compressed))
    } else {
        let _zeroized = Zeroizing::new(compressed);
        (PayloadCompressionV1::None, Cow::Borrowed(raw))
    }
}

/// Compresses a plaintext payload before sealing when doing so saves >= 10% and >= 64 bytes.
pub fn compress_payload_selective(raw: &[u8]) -> (PayloadCompressionV1, Cow<'_, [u8]>) {
    try_compress_payload(raw, COMPRESSION_MIN_RAW_BYTES, |raw_len, comp_len| {
        raw_len.saturating_sub(comp_len) >= COMPRESSION_MIN_SAVINGS_BYTES
            && comp_len.saturating_mul(100) <= raw_len.saturating_mul(COMPRESSION_MAX_RATIO_PERCENT)
    })
}

/// Fail-closed streaming bounded decompression (never pre-allocates from untrusted headers).
pub fn decompress_payload_bounded(
    compression: PayloadCompressionV1,
    encoded: &[u8],
    max_output_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    match compression {
        PayloadCompressionV1::None => {
            if encoded.len() > max_output_bytes {
                return Err(CryptoError::InvalidCipherObject);
            }
            Ok(Zeroizing::new(encoded.to_vec()))
        }
        PayloadCompressionV1::Zstd => {
            if encoded.is_empty() {
                return Err(CryptoError::InvalidCipherObject);
            }
            let mut decoder = zstd::stream::read::Decoder::with_buffer(encoded)
                .map_err(|_| CryptoError::InvalidCipherObject)?
                .single_frame();
            decoder
                .window_log_max(ZSTD_MAX_WINDOW_LOG)
                .map_err(|_| CryptoError::InvalidCipherObject)?;

            let limit_plus_one = u64::try_from(max_output_bytes)
                .ok()
                .and_then(|v| v.checked_add(1))
                .ok_or(CryptoError::InvalidCipherObject)?;

            let mut out = Zeroizing::new(Vec::new());
            let mut buf = Zeroizing::new([0u8; 8192]);
            {
                let mut limited = (&mut decoder).take(limit_plus_one);
                loop {
                    match limited.read(&mut *buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let next_len = out.len().saturating_add(n);
                            if next_len > max_output_bytes {
                                return Err(CryptoError::InvalidCipherObject);
                            }
                            out.try_reserve(n)
                                .map_err(|_| CryptoError::InvalidCipherObject)?;
                            out.extend_from_slice(&buf[..n]);
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return Err(CryptoError::InvalidCipherObject),
                    }
                }
            }

            decoder
                .finish_frame()
                .map_err(|_| CryptoError::InvalidCipherObject)?;
            let remaining = decoder.into_inner();
            if !remaining.is_empty() {
                return Err(CryptoError::InvalidCipherObject);
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random_bytes(len: usize, seed: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut hasher = blake3::Hasher::new();
        hasher.update(seed);
        let mut xof = hasher.finalize_xof();
        out.resize(len, 0);
        xof.fill(&mut out);
        out
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn selective_compression_skips_small_and_incompressible_and_compresses_structured_data() {
        let small = b"{\"typing\":true}".repeat(4);
        assert!(small.len() < COMPRESSION_MIN_RAW_BYTES);
        let (codec, body) = compress_payload_selective(&small);
        assert_eq!(codec, PayloadCompressionV1::None);
        assert_eq!(body.as_ref(), small.as_slice());

        let compressible =
            b"{\"type\":\"message\",\"body\":\"hello noosalt peer channel\"}\n".repeat(400);
        let (codec, body) = compress_payload_selective(&compressible);
        assert_eq!(codec, PayloadCompressionV1::Zstd);
        assert!(body.len() < compressible.len() / 10);
        let restored = decompress_payload_bounded(codec, &body, compressible.len()).expect("open");
        assert_eq!(restored.as_slice(), compressible.as_slice());

        let incompressible = pseudo_random_bytes(128 * 1024, b"incompressible-probe-test");
        let (codec, body) = compress_payload_selective(&incompressible);
        assert_eq!(codec, PayloadCompressionV1::None);
        assert_eq!(body.as_ref(), incompressible.as_slice());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn decompress_rejects_zip_bomb_truncated_frame_and_trailing_garbage() {
        let bomb_plain = vec![0u8; 2 * 1024 * 1024];
        let bomb_zstd = compress_zstd_bytes(&bomb_plain).expect("compress bomb");
        assert!(bomb_zstd.len() < 1024);

        // Exact cap passes when matching, exceeds cap by 1 fails closed.
        let ok =
            decompress_payload_bounded(PayloadCompressionV1::Zstd, &bomb_zstd, bomb_plain.len())
                .expect("exact bound succeeds");
        assert_eq!(ok.len(), bomb_plain.len());

        assert_eq!(
            decompress_payload_bounded(PayloadCompressionV1::Zstd, &bomb_zstd, 4096),
            Err(CryptoError::InvalidCipherObject)
        );
        assert_eq!(
            decompress_payload_bounded(
                PayloadCompressionV1::Zstd,
                &bomb_zstd,
                bomb_plain.len() - 1
            ),
            Err(CryptoError::InvalidCipherObject)
        );

        let sample = b"noosalt structured frame test ".repeat(100);
        let valid = compress_zstd_bytes(&sample).expect("compress sample");

        // Truncated zstd frame must fail.
        for cut in [0, 1, 4, valid.len() / 2, valid.len() - 1] {
            assert_eq!(
                decompress_payload_bounded(PayloadCompressionV1::Zstd, &valid[..cut], sample.len()),
                Err(CryptoError::InvalidCipherObject)
            );
        }

        // Trailing non-zstd bytes must fail.
        let mut with_garbage = valid.clone();
        with_garbage.extend_from_slice(b"trailing");
        assert_eq!(
            decompress_payload_bounded(PayloadCompressionV1::Zstd, &with_garbage, sample.len()),
            Err(CryptoError::InvalidCipherObject)
        );

        // Concatenated second frame (even empty) must fail.
        let empty_frame = compress_zstd_bytes(b"").expect("compress empty");
        let mut concatenated = valid;
        concatenated.extend_from_slice(&empty_frame);
        assert_eq!(
            decompress_payload_bounded(PayloadCompressionV1::Zstd, &concatenated, sample.len() * 2),
            Err(CryptoError::InvalidCipherObject)
        );
    }
}
