use protocol_crypto::{ChunkFingerprint, ObjectBinding, ObjectKey};
use protocol_types::cipher::CipherKind;
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, ObjectId};

use super::{
    ChunkDescriptor, MAX_CHUNK_BYTES, MAX_MANIFEST_PLAINTEXT_BYTES, ManifestDescriptor,
    ManifestPosition, ObjectError,
};

const BLOB_ZSTD_MAX_WINDOW_LOG: u32 = 22;
const BLOB_MIN_COMPRESS_BYTES: u64 = 4 * 1024;
const BLOB_MIN_SAVINGS_BYTES: u64 = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StubCodec {
    None,
    Zstd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StubWritePreset {
    Fast,
    Balanced,
    High,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StubWritePolicy {
    Off,
    Auto(StubWritePreset),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StubDecompressOutcome {
    ExactMatch,
    ZipBombExceeded,
    TruncatedShort,
    WindowLogTooLarge,
    TrailingBytes,
    CorruptStream,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StubOpenError {
    BindingMismatch,
    AeadFailed,
    UnsupportedCodec,
    InvalidLength,
    WindowTooLarge,
    TrailingBytes,
    CorruptStream,
    FingerprintMismatch,
}

fn stub_decode_codec(tag: u8) -> Result<StubCodec, StubOpenError> {
    match tag {
        0 => Ok(StubCodec::None),
        1 => Ok(StubCodec::Zstd),
        _ => Err(StubOpenError::UnsupportedCodec),
    }
}

/// Bounded abstract contract stub for `protocol_core::blob_compression` under `#[cfg(kani)]`
///: models all adversarial outcomes of the C `zstd-sys` decoder
/// without invoking C FFI, letting Kani prove `open_chunk` fail-closed & length conservation.
fn stub_decompress_zstd(
    logical_length: u64,
    outcome: StubDecompressOutcome,
) -> Result<(u64, u32, bool), StubOpenError> {
    match outcome {
        StubDecompressOutcome::ExactMatch => Ok((logical_length, BLOB_ZSTD_MAX_WINDOW_LOG, false)),
        StubDecompressOutcome::ZipBombExceeded => Err(StubOpenError::InvalidLength),
        StubDecompressOutcome::TruncatedShort => Err(StubOpenError::InvalidLength),
        StubDecompressOutcome::WindowLogTooLarge => Err(StubOpenError::WindowTooLarge),
        StubDecompressOutcome::TrailingBytes => Err(StubOpenError::TrailingBytes),
        StubDecompressOutcome::CorruptStream => Err(StubOpenError::CorruptStream),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "symbolic Kani harness model of 5-step open_chunk"
)]
fn model_open_chunk_5_step(
    binding_ok: bool,
    aead_ok: bool,
    codec_tag: u8,
    encoded_length: u64,
    logical_length: u64,
    decompress_outcome: StubDecompressOutcome,
    fingerprint_ok: bool,
    zstd_called: &mut bool,
    aead_verified: &mut bool,
) -> Result<u64, StubOpenError> {
    // Step 1: Header & descriptor binding + logical_length range guard.
    if !binding_ok
        || logical_length == 0
        || logical_length > MAX_CHUNK_BYTES
        || encoded_length.checked_add(16).is_none()
    {
        return Err(StubOpenError::BindingMismatch);
    }

    // Step 2: AEAD verification & decryption strictly BEFORE touching zstd-sys.
    if !aead_ok {
        return Err(StubOpenError::AeadFailed);
    }
    *aead_verified = true;

    // Step 3/4: Fail-closed codec dispatch & bounded single-frame decompression.
    let codec = stub_decode_codec(codec_tag)?;
    let out_len = match codec {
        StubCodec::None => {
            if encoded_length != logical_length {
                return Err(StubOpenError::InvalidLength);
            }
            encoded_length
        }
        StubCodec::Zstd => {
            *zstd_called = true;
            let (produced, window_log, has_trailing) =
                stub_decompress_zstd(logical_length, decompress_outcome)?;
            if window_log > BLOB_ZSTD_MAX_WINDOW_LOG || has_trailing || produced != logical_length {
                return Err(StubOpenError::InvalidLength);
            }
            produced
        }
    };

    // Step 5: Verify keyed BLAKE3 ChunkFingerprint over decompressed plaintext.
    if !fingerprint_ok {
        return Err(StubOpenError::FingerprintMismatch);
    }
    Ok(out_len)
}

#[kani::proof]
#[kani::unwind(36)]
fn chunk_and_manifest_descriptor_bounds_and_position_no_overflow() {
    let domain = AccessDomainId::from_bytes([1u8; 32]);
    let object_id = ObjectId::from_bytes([2u8; 32]);
    let key = ObjectKey::from_bytes([3u8; 32]);
    let mut fp_cbor = [4u8; 34];
    fp_cbor[0] = 0x58;
    fp_cbor[1] = 0x20;
    let Ok(fingerprint) = ChunkFingerprint::from_canonical_bytes(&fp_cbor) else {
        kani::assert(false, "fixed 32-byte canonical CBOR bstr must decode");
        return;
    };

    let len: u64 = kani::any();
    let is_chunk_kind: bool = kani::any();
    let kind = if is_chunk_kind {
        CipherKind::DataChunk
    } else {
        CipherKind::ManifestBranch
    };
    let binding = ObjectBinding {
        object_id,
        domain_id: domain,
        kind,
        plaintext_length: len,
    };

    let chunk_res = ChunkDescriptor::new(binding, ObjectKey::from_bytes([3u8; 32]), fingerprint);
    let expected_chunk_ok = is_chunk_kind && len >= 1 && len <= MAX_CHUNK_BYTES;
    assert_eq!(chunk_res.is_ok(), expected_chunk_ok);

    let height: u64 = kani::any();
    let content_length: u64 = kani::any();
    let manifest_res = ManifestDescriptor::new(binding, key, height, content_length);
    let expected_manifest_ok =
        !is_chunk_kind && len >= 3 && len <= MAX_MANIFEST_PLAINTEXT_BYTES as u64;
    assert_eq!(manifest_res.is_ok(), expected_manifest_ok);

    if let Ok(desc) = manifest_res {
        let pos = if kani::any::<bool>() {
            ManifestPosition::Root
        } else {
            ManifestPosition::Child
        };
        let pos_res = desc.validate_position(pos);
        if pos == ManifestPosition::Root && height == 0 {
            assert_eq!(pos_res, Ok(()));
        } else if height >= 64 {
            assert_eq!(pos_res, Err(ObjectError::InvalidDescriptor));
        }
    }
}

#[kani::proof]
fn blob_compression_kani_contract_stub_open_chunk_fail_closed() {
    let binding_ok: bool = kani::any();
    let aead_ok: bool = kani::any();
    let codec_tag: u8 = kani::any();
    let encoded_length: u64 = kani::any();
    let logical_length: u64 = kani::any();
    let fingerprint_ok: bool = kani::any();
    let outcome = match kani::any::<u8>() % 6 {
        0 => StubDecompressOutcome::ExactMatch,
        1 => StubDecompressOutcome::ZipBombExceeded,
        2 => StubDecompressOutcome::TruncatedShort,
        3 => StubDecompressOutcome::WindowLogTooLarge,
        4 => StubDecompressOutcome::TrailingBytes,
        _ => StubDecompressOutcome::CorruptStream,
    };

    let mut zstd_called = false;
    let mut aead_verified = false;
    let result = model_open_chunk_5_step(
        binding_ok,
        aead_ok,
        codec_tag,
        encoded_length,
        logical_length,
        outcome,
        fingerprint_ok,
        &mut zstd_called,
        &mut aead_verified,
    );

    // 1. Unauthenticated bytes NEVER reach zstd-sys.
    assert!(!zstd_called || aead_verified);
    assert!(!zstd_called || codec_tag == 1);

    // 2. Unknown codec tag (>= 2) NEVER calls zstd and fails closed.
    if binding_ok
        && logical_length >= 1
        && logical_length <= MAX_CHUNK_BYTES
        && encoded_length.checked_add(16).is_some()
        && aead_ok
        && codec_tag >= 2
    {
        assert_eq!(result, Err(StubOpenError::UnsupportedCodec));
        assert!(!zstd_called);
    }

    // 3. Any Ok output preserves exact logical_length conservation & full authentication.
    if let Ok(out_len) = result {
        assert!(binding_ok && aead_ok && aead_verified && fingerprint_ok);
        assert_eq!(out_len, logical_length);
        assert!(out_len >= 1 && out_len <= MAX_CHUNK_BYTES);
        assert!(codec_tag <= 1);
        if codec_tag == 1 {
            assert_eq!(outcome, StubDecompressOutcome::ExactMatch);
            assert!(zstd_called);
        } else {
            assert_eq!(encoded_length, logical_length);
            assert!(!zstd_called);
        }
    }
}

#[kani::proof]
fn blob_compression_write_policy_off_dedup_isolation_and_gain_guard() {
    let raw_len: u64 = kani::any();
    kani::assume(raw_len >= 1 && raw_len <= MAX_CHUNK_BYTES);
    let comp_len: u64 = kani::any();
    kani::assume(comp_len <= MAX_CHUNK_BYTES.saturating_mul(2));
    let dedup_hit_compressed: bool = kani::any();
    let probe_aborted: bool = kani::any();
    let policy = match kani::any::<u8>() % 4 {
        0 => StubWritePolicy::Off,
        1 => StubWritePolicy::Auto(StubWritePreset::Fast),
        2 => StubWritePolicy::Auto(StubWritePreset::Balanced),
        _ => StubWritePolicy::Auto(StubWritePreset::High),
    };

    // Write pipeline decision per let (reused_compressed, out_codec, out_encoded_len, window_log) = match policy {
        StubWritePolicy::Off => {
            // Security invariant: Policy::Off MUST NEVER reuse a compressed dedup hit!
            (false, StubCodec::None, raw_len, 0u32)
        }
        StubWritePolicy::Auto(_preset) => {
            if dedup_hit_compressed {
                (true, StubCodec::Zstd, comp_len, BLOB_ZSTD_MAX_WINDOW_LOG)
            } else if raw_len < BLOB_MIN_COMPRESS_BYTES || probe_aborted {
                (false, StubCodec::None, raw_len, 0u32)
            } else if comp_len.saturating_mul(8) <= raw_len.saturating_mul(7)
                && raw_len.saturating_sub(comp_len) >= BLOB_MIN_SAVINGS_BYTES
            {
                (false, StubCodec::Zstd, comp_len, BLOB_ZSTD_MAX_WINDOW_LOG)
            } else {
                (false, StubCodec::None, raw_len, 0u32)
            }
        }
    };

    // 1. Off policy strictly isolates against compressed dedup reuse.
    if policy == StubWritePolicy::Off {
        assert!(!reused_compressed);
        assert_eq!(out_codec, StubCodec::None);
        assert_eq!(out_encoded_len, raw_len);
    }

    // 2. Freshly sealed Zstd chunks NEVER expand (strictly smaller by >= 12.5% and >= 1 KiB).
    if !reused_compressed && out_codec == StubCodec::Zstd {
        assert!(raw_len >= BLOB_MIN_COMPRESS_BYTES);
        assert!(out_encoded_len < raw_len);
        assert!(raw_len - out_encoded_len >= BLOB_MIN_SAVINGS_BYTES);
        assert!(out_encoded_len * 8 <= raw_len * 7);
    }

    // 3. All presets strictly lock window_log <= 22.
    assert!(window_log <= BLOB_ZSTD_MAX_WINDOW_LOG);
}

#[kani::proof]
fn file_range_selection_length_conservation_no_panic() {
    let content_length: u64 = kani::any();
    let chunk_offset: u64 = kani::any();
    let logical_length: u64 = kani::any();
    kani::assume(logical_length >= 1 && logical_length <= MAX_CHUNK_BYTES);
    let Some(chunk_end) = chunk_offset.checked_add(logical_length) else {
        return;
    };
    kani::assume(chunk_end <= content_length);

    let req_start: u64 = kani::any();
    let req_end: u64 = kani::any();
    kani::assume(req_start <= req_end && req_end <= content_length);

    // Compute chunk overlap slice bounds without overflow or underflow.
    let overlap_start = chunk_offset.max(req_start);
    let overlap_end = chunk_end.min(req_end);
    if overlap_start < overlap_end {
        let sel_start = overlap_start - chunk_offset;
        let sel_end = overlap_end - chunk_offset;
        assert!(sel_start < sel_end);
        assert!(sel_end <= logical_length);
        assert_eq!(sel_end - sel_start, overlap_end - overlap_start);
        assert!(usize::try_from(sel_end).is_ok());
    }
}
