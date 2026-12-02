//! Pure-Rust binary framing codec (`NSAK1`) for Android Keystore AES-256-GCM sealed master keys.
//!
//! Kept platform-independent so unit tests and fuzzers exercise the exact production wire framing
//! on Linux/macOS/Windows CI hosts as well as Android targets.

use node_substrate::hal::HalError;

pub const MAX_SEALED_BLOB_LEN: usize = 4096;
pub const ANDROID_GCM_IV_LEN: usize = 12;
pub const ANDROID_GCM_TAG_LEN: usize = 16;
pub const BLOB_MAGIC: &[u8; 5] = b"NSAK1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AndroidGcmSealed {
    pub iv: [u8; ANDROID_GCM_IV_LEN],
    pub ciphertext: Vec<u8>,
}

impl AndroidGcmSealed {
    pub fn from_parts(iv: [u8; ANDROID_GCM_IV_LEN], ciphertext: Vec<u8>) -> Result<Self, HalError> {
        if ciphertext.len() < ANDROID_GCM_TAG_LEN {
            return Err(HalError::Key("invalid android gcm output".into()));
        }
        Ok(Self { iv, ciphertext })
    }
}

pub fn encode_sealed_blob(sealed: &AndroidGcmSealed) -> Result<Vec<u8>, HalError> {
    if sealed.ciphertext.len() < ANDROID_GCM_TAG_LEN {
        return Err(HalError::Key("invalid android gcm output".into()));
    }
    let header_len = BLOB_MAGIC.len() + 1 + ANDROID_GCM_IV_LEN + 4;
    let total = header_len
        .checked_add(sealed.ciphertext.len())
        .filter(|n| *n <= MAX_SEALED_BLOB_LEN)
        .ok_or_else(|| HalError::Key("sealed blob too large".into()))?;
    let ct_len = u32::try_from(sealed.ciphertext.len())
        .map_err(|_| HalError::Key("ct len overflow".into()))?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(BLOB_MAGIC);
    out.push(u8::try_from(ANDROID_GCM_IV_LEN).map_err(|_| HalError::Key("iv len".into()))?);
    out.extend_from_slice(&sealed.iv);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&sealed.ciphertext);
    Ok(out)
}

pub fn decode_sealed_blob(bytes: &[u8]) -> Result<AndroidGcmSealed, HalError> {
    let header_len = BLOB_MAGIC.len() + 1 + ANDROID_GCM_IV_LEN + 4;
    if bytes.len() > MAX_SEALED_BLOB_LEN || bytes.len() < header_len + ANDROID_GCM_TAG_LEN {
        return Err(HalError::Key("corrupt android sealed blob length".into()));
    }
    if &bytes[..BLOB_MAGIC.len()] != BLOB_MAGIC {
        return Err(HalError::Key("invalid android sealed blob magic".into()));
    }
    if usize::from(bytes[BLOB_MAGIC.len()]) != ANDROID_GCM_IV_LEN {
        return Err(HalError::Key("invalid android sealed blob iv len".into()));
    }
    let iv_start = BLOB_MAGIC.len() + 1;
    let iv_end = iv_start + ANDROID_GCM_IV_LEN;
    let ct_len = u32::from_be_bytes([
        bytes[iv_end],
        bytes[iv_end + 1],
        bytes[iv_end + 2],
        bytes[iv_end + 3],
    ]) as usize;
    if ct_len < ANDROID_GCM_TAG_LEN || header_len.checked_add(ct_len) != Some(bytes.len()) {
        return Err(HalError::Key("corrupt android sealed blob ct len".into()));
    }
    let iv: [u8; ANDROID_GCM_IV_LEN] = bytes[iv_start..iv_end]
        .try_into()
        .map_err(|_| HalError::Key("invalid android sealed blob iv".into()))?;
    AndroidGcmSealed::from_parts(iv, bytes[header_len..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_sealed_blob_codec_roundtrips_and_rejects_malformed_frames() {
        let sealed = AndroidGcmSealed::from_parts([0x5A; ANDROID_GCM_IV_LEN], vec![0x99; 48])
            .expect("valid sealed");
        let encoded = encode_sealed_blob(&sealed).expect("encode");
        let decoded = decode_sealed_blob(&encoded).expect("decode");
        assert_eq!(decoded, sealed);

        // Bad magic
        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert!(decode_sealed_blob(&bad_magic).is_err());

        // Bad IV length byte
        let mut bad_iv_len = encoded.clone();
        bad_iv_len[BLOB_MAGIC.len()] = 16;
        assert!(decode_sealed_blob(&bad_iv_len).is_err());

        // Trailing bytes rejected
        let mut trailing = encoded.clone();
        trailing.push(0x00);
        assert!(decode_sealed_blob(&trailing).is_err());

        // Truncated below GCM tag length rejected
        let truncated = &encoded[..BLOB_MAGIC.len() + 1 + ANDROID_GCM_IV_LEN + 4 + 8];
        assert!(decode_sealed_blob(truncated).is_err());

        // Mismatched declared ct_len rejected
        let mut bad_len = encoded.clone();
        let len_off = BLOB_MAGIC.len() + 1 + ANDROID_GCM_IV_LEN;
        bad_len[len_off..len_off + 4].copy_from_slice(&999u32.to_be_bytes());
        assert!(decode_sealed_blob(&bad_len).is_err());

        // Oversized blob rejected on both encode and decode
        let huge = AndroidGcmSealed {
            iv: [0x11; ANDROID_GCM_IV_LEN],
            ciphertext: vec![0x22; MAX_SEALED_BLOB_LEN],
        };
        assert!(encode_sealed_blob(&huge).is_err());
        assert!(decode_sealed_blob(&vec![0u8; MAX_SEALED_BLOB_LEN + 1]).is_err());

        // Ciphertext shorter than GCM tag rejected
        assert!(AndroidGcmSealed::from_parts([0; ANDROID_GCM_IV_LEN], vec![1; 15]).is_err());
    }
}
