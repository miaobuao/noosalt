use protocol_crypto::{CryptoError, LocalStoreKey, open_local_record, seal_local_record};
use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::local::{
    EncryptedLocalRecordV1, LocalRecordBinding, LocalRecordPurpose, RecordRevision,
};
use protocol_types::{LocalRecordId, LocalStoreId};

use super::support::{FailingEntropy, TestEntropy};

fn binding() -> LocalRecordBinding {
    LocalRecordBinding {
        store: LocalStoreId::from_bytes([0x41; 32]),
        record: LocalRecordId::from_bytes([0x44; 32]),
        revision: RecordRevision::from_u64(u64::MAX).unwrap(),
        purpose: LocalRecordPurpose::FileOperation,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_records_match_independent_hkdf_cbor_and_libsodium_vector() {
    let key = LocalStoreKey::from_bytes([0x42; 32]);
    let record =
        seal_local_record(&key, binding(), b"operation\0\xff", &mut TestEntropy(0x70)).unwrap();
    let expected = hex::decode(include_str!("../vectors/local_record.v1.hex").trim()).unwrap();
    assert_eq!(record.to_canonical_bytes(), expected);
    assert_eq!(
        EncryptedLocalRecordV1::from_canonical_bytes(&expected),
        Ok(record.clone())
    );
    assert_eq!(
        open_local_record(&key, binding(), &record)
            .unwrap()
            .as_bytes(),
        b"operation\0\xff"
    );
    for length in 0..expected.len() {
        assert!(EncryptedLocalRecordV1::from_canonical_bytes(&expected[..length]).is_err());
    }
    let mut trailing = expected;
    trailing.push(0);
    assert_eq!(
        EncryptedLocalRecordV1::from_canonical_bytes(&trailing),
        Err(DecodeError::TrailingData)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_ciphertext_authenticates_every_context_field_and_fails_without_entropy() {
    let key = LocalStoreKey::from_bytes([0x42; 32]);
    let original = seal_local_record(
        &key,
        binding(),
        b"private operation",
        &mut TestEntropy(0x70),
    )
    .unwrap();
    for field in 0..4 {
        let mut changed = binding();
        match field {
            0 => changed.store = LocalStoreId::from_bytes([0x40; 32]),
            1 => changed.record = LocalRecordId::from_bytes([0x45; 32]),
            2 => changed.revision = RecordRevision::FIRST,
            _ => changed.purpose = LocalRecordPurpose::StoreCheck,
        }
        assert!(matches!(
            open_local_record(&key, changed, &original),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
    for index in 0..original.ciphertext.len() {
        let mut changed = original.clone();
        changed.ciphertext[index] ^= 1;
        assert!(matches!(
            open_local_record(&key, binding(), &changed),
            Err(CryptoError::AuthenticationFailed)
        ));
    }
    let other_key = LocalStoreKey::from_bytes([0x43; 32]);
    assert!(matches!(
        open_local_record(&other_key, binding(), &original),
        Err(CryptoError::AuthenticationFailed)
    ));
    let id = key.record_id(binding().store, binding().purpose, b"locator");
    assert_eq!(
        id,
        key.record_id(binding().store, binding().purpose, b"locator")
    );
    assert_ne!(
        id,
        other_key.record_id(binding().store, binding().purpose, b"locator")
    );
    assert_ne!(
        id,
        key.record_id(binding().store, LocalRecordPurpose::StoreCheck, b"locator")
    );
    assert_ne!(
        id,
        key.record_id(binding().store, binding().purpose, b"other locator")
    );
    assert_ne!(
        id,
        key.record_id(
            LocalStoreId::from_bytes([0x40; 32]),
            binding().purpose,
            b"locator"
        )
    );
    let mut short = original.clone();
    short.ciphertext.truncate(15);
    assert_eq!(
        EncryptedLocalRecordV1::from_canonical_bytes(&short.to_canonical_bytes()),
        Err(DecodeError::InvalidValue)
    );
    assert!(matches!(
        open_local_record(&key, binding(), &short),
        Err(CryptoError::InvalidCipherObject)
    ));
    assert!(matches!(
        LocalStoreKey::generate(&mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    ));
    assert_eq!(
        seal_local_record(&key, binding(), b"", &mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    );
    let next = seal_local_record(
        &key,
        binding(),
        b"private operation",
        &mut TestEntropy(0x71),
    )
    .unwrap();
    assert_ne!(original, next);
}
