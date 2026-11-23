use protocol_crypto::KeyHostError;
use protocol_types::LocalStoreId;

pub(crate) const MAX_SEALED_BLOB_LEN: usize = 4096;
pub(crate) const ANDROID_GCM_IV_LEN: usize = 12;
pub(crate) const ANDROID_GCM_TAG_LEN: usize = 16;

const BLOB_MAGIC: &[u8; 5] = b"NSAK1";
const AAD_DOMAIN: &[u8] = b"noosalt-android-keystore-v1";
const STORE_LEN: usize = 32;
const AAD_LEN: usize = AAD_DOMAIN.len() + STORE_LEN;
const HEADER_LEN: usize = BLOB_MAGIC.len() + STORE_LEN + 1 + ANDROID_GCM_IV_LEN + 4;

pub(crate) struct ParsedSealedBlob<'a> {
    pub(crate) iv: &'a [u8],
    pub(crate) ciphertext: &'a [u8],
}

pub(crate) fn keystore_alias(store: LocalStoreId) -> String {
    format!("noosalt.store_key.v1.{}", hex::encode(store.as_bytes()))
}

pub(crate) fn build_aad(store: LocalStoreId) -> [u8; AAD_LEN] {
    let mut out = [0_u8; AAD_LEN];
    out[..AAD_DOMAIN.len()].copy_from_slice(AAD_DOMAIN);
    out[AAD_DOMAIN.len()..].copy_from_slice(store.as_bytes());
    out
}

pub(crate) fn encode_sealed_blob(
    store: LocalStoreId,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, KeyHostError> {
    if iv.len() != ANDROID_GCM_IV_LEN || ciphertext.len() < ANDROID_GCM_TAG_LEN {
        return Err(KeyHostError::InvalidKey);
    }
    let total_len = HEADER_LEN
        .checked_add(ciphertext.len())
        .ok_or(KeyHostError::InvalidKey)?;
    if total_len > MAX_SEALED_BLOB_LEN {
        return Err(KeyHostError::InvalidKey);
    }
    let ct_len = u32::try_from(ciphertext.len()).map_err(|_| KeyHostError::InvalidKey)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(store.as_bytes());
    out.push(u8::try_from(ANDROID_GCM_IV_LEN).map_err(|_| KeyHostError::InvalidKey)?);
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

pub(crate) fn decode_sealed_blob<'a>(
    store: LocalStoreId,
    bytes: &'a [u8],
) -> Result<ParsedSealedBlob<'a>, KeyHostError> {
    if bytes.len() > MAX_SEALED_BLOB_LEN || bytes.len() < HEADER_LEN + ANDROID_GCM_TAG_LEN {
        return Err(KeyHostError::InvalidKey);
    }
    if &bytes[..BLOB_MAGIC.len()] != BLOB_MAGIC {
        return Err(KeyHostError::InvalidKey);
    }
    let store_start = BLOB_MAGIC.len();
    let store_end = store_start + STORE_LEN;
    if &bytes[store_start..store_end] != store.as_bytes() {
        return Err(KeyHostError::InvalidKey);
    }
    if bytes[store_end] as usize != ANDROID_GCM_IV_LEN {
        return Err(KeyHostError::InvalidKey);
    }
    let iv_start = store_end + 1;
    let iv_end = iv_start + ANDROID_GCM_IV_LEN;
    let ct_len = u32::from_be_bytes([
        bytes[iv_end],
        bytes[iv_end + 1],
        bytes[iv_end + 2],
        bytes[iv_end + 3],
    ]) as usize;
    if ct_len < ANDROID_GCM_TAG_LEN || HEADER_LEN.checked_add(ct_len) != Some(bytes.len()) {
        return Err(KeyHostError::InvalidKey);
    }
    Ok(ParsedSealedBlob {
        iv: &bytes[iv_start..iv_end],
        ciphertext: &bytes[HEADER_LEN..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_blob_roundtrips_and_rejects_mismatches() {
        let store = LocalStoreId::from_bytes([0x55; 32]);
        let other = LocalStoreId::from_bytes([0x66; 32]);
        let iv = [0xAA; ANDROID_GCM_IV_LEN];
        let ciphertext = vec![0xBB; 64];

        let encoded = encode_sealed_blob(store, &iv, &ciphertext).unwrap();
        let parsed = decode_sealed_blob(store, &encoded).unwrap();
        assert_eq!(parsed.iv, &iv);
        assert_eq!(parsed.ciphertext, ciphertext.as_slice());
        assert!(keystore_alias(store).starts_with("noosalt.store_key.v1."));
        assert_eq!(build_aad(store).len(), AAD_LEN);

        assert_eq!(
            decode_sealed_blob(other, &encoded).err(),
            Some(KeyHostError::InvalidKey)
        );
        for end in [0, 4, HEADER_LEN, encoded.len() - 1] {
            assert_eq!(
                decode_sealed_blob(store, &encoded[..end]).err(),
                Some(KeyHostError::InvalidKey)
            );
        }
        let mut wrong_magic = encoded.clone();
        wrong_magic[0] ^= 1;
        assert_eq!(
            decode_sealed_blob(store, &wrong_magic).err(),
            Some(KeyHostError::InvalidKey)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_sealed_blob(store, &trailing).err(),
            Some(KeyHostError::InvalidKey)
        );
        assert_eq!(
            encode_sealed_blob(store, &[0; 8], &ciphertext).err(),
            Some(KeyHostError::InvalidKey)
        );
        assert_eq!(
            encode_sealed_blob(store, &iv, &[0; 15]).err(),
            Some(KeyHostError::InvalidKey)
        );
        let huge = vec![0_u8; MAX_SEALED_BLOB_LEN];
        assert_eq!(
            encode_sealed_blob(store, &iv, &huge).err(),
            Some(KeyHostError::InvalidKey)
        );
    }
}
