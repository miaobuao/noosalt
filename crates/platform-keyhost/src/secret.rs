use peer_workflows::KeyHostError;
use protocol_crypto::LocalStoreKey;
use protocol_types::LocalStoreId;
use protocol_types::codec::{Decoder, Encoder, SchemaVersion, WireValue};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"resource-platform-store-key-v1";

pub(crate) fn encode(store: LocalStoreId, key: &LocalStoreKey) -> Zeroizing<Vec<u8>> {
    let mut encoder = Encoder::default();
    encoder.array(4);
    SchemaVersion.encode(&mut encoder);
    encoder.bytes(DOMAIN);
    store.encode(&mut encoder);
    encoder.bytes(key.expose_secret());
    Zeroizing::new(encoder.into_bytes())
}

pub(crate) fn decode(store: LocalStoreId, bytes: &[u8]) -> Result<LocalStoreKey, KeyHostError> {
    let decode = || {
        let mut decoder = Decoder::new(bytes);
        decoder.array(4)?;
        SchemaVersion::decode(&mut decoder)?;
        if decoder.bytes()? != DOMAIN || LocalStoreId::decode(&mut decoder)? != store {
            return Err(protocol_types::codec::DecodeError::InvalidValue);
        }
        let secret = Zeroizing::new(decoder.fixed_bytes()?);
        decoder.finish()?;
        Ok(LocalStoreKey::from_bytes(*secret))
    };
    decode().map_err(|_| KeyHostError::InvalidKey)
}

pub(crate) fn same(first: &LocalStoreKey, second: &LocalStoreKey) -> bool {
    // BLAKE3 Hash equality is constant-time, unlike byte-array equality.
    blake3::Hash::from_bytes(*first.expose_secret())
        == blake3::Hash::from_bytes(*second.expose_secret())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn map_writer_error(error: replica_kernel::repository::RepositoryError) -> KeyHostError {
    match error {
        replica_kernel::repository::RepositoryError::Busy => KeyHostError::Busy,
        replica_kernel::repository::RepositoryError::Corrupt => KeyHostError::InvalidKey,
        replica_kernel::repository::RepositoryError::OutcomeUnknown => KeyHostError::OutcomeUnknown,
        _ => KeyHostError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn platform_payload_is_strict_installation_bound_private_data() {
        let store = LocalStoreId::from_bytes([0x41; 32]);
        let key = LocalStoreKey::from_bytes([0x42; 32]);
        let bytes = encode(store, &key);
        assert!(same(&key, &decode(store, &bytes).unwrap()));
        assert!(!same(&key, &LocalStoreKey::from_bytes([0x43; 32])));
        assert!(decode(LocalStoreId::from_bytes([0x40; 32]), &bytes).is_err());
        for end in [0, 1, 2, bytes.len() - 1] {
            assert!(decode(store, &bytes[..end]).is_err());
        }
        for mode in 0..4 {
            let mut changed = Zeroizing::new(bytes.to_vec());
            match mode {
                0 => changed[0] = 0x85,
                1 => changed[1] = 2,
                2 => changed[5] ^= 1,
                _ => changed.push(0),
            }
            assert!(decode(store, &changed).is_err());
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn writer_error_mapping_preserves_outcome_unknown() {
        use replica_kernel::repository::RepositoryError;
        assert_eq!(map_writer_error(RepositoryError::Busy), KeyHostError::Busy);
        assert_eq!(
            map_writer_error(RepositoryError::Corrupt),
            KeyHostError::InvalidKey
        );
        assert_eq!(
            map_writer_error(RepositoryError::OutcomeUnknown),
            KeyHostError::OutcomeUnknown
        );
        assert_eq!(
            map_writer_error(RepositoryError::Unavailable),
            KeyHostError::Unavailable
        );
    }
}
