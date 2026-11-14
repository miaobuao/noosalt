use resource_crypto::{LocalStoreKey, seal_local_record};
use resource_service::SessionCreationPlan;
use resource_types::LocalStoreId;
use resource_types::codec::{Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::local::{LocalRecordBinding, LocalRecordPurpose};

use super::*;

const PURPOSE: &[u8] = b"resource-session-creation-v1";

fn unpack(bytes: &[u8]) -> (LocalStoreId, [EncryptedLocalRecordV1; 2]) {
    let mut decoder = Decoder::new(bytes);
    decoder.array(5).unwrap();
    SchemaVersion::decode(&mut decoder).unwrap();
    assert_eq!(decoder.bytes().unwrap(), PURPOSE);
    let store = LocalStoreId::decode(&mut decoder).unwrap();
    let values = [
        EncryptedLocalRecordV1::decode(&mut decoder).unwrap(),
        EncryptedLocalRecordV1::decode(&mut decoder).unwrap(),
    ];
    decoder.finish().unwrap();
    (store, values)
}

fn repack(store: LocalStoreId, values: [EncryptedLocalRecordV1; 2]) -> SessionCreationPlan {
    let mut encoder = Encoder::default();
    encoder.array(5);
    SchemaVersion.encode(&mut encoder);
    encoder.bytes(PURPOSE);
    store.encode(&mut encoder);
    for value in values {
        value.encode(&mut encoder);
    }
    SessionCreationPlan::from_canonical_bytes(&encoder.into_bytes()).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn creation_plans_have_one_fixed_purpose_bound_schema_one_shape_without_runtime_state() {
    // Independent CBOR bytes: a five-field envelope and two opaque AEAD values.
    let mut bytes = vec![0x85, 1, 0x58, 28];
    bytes.extend_from_slice(PURPOSE);
    bytes.extend_from_slice(&[0x58, 32]);
    bytes.extend_from_slice(&[0x41; 32]);
    for byte in [0x60, 0x61] {
        bytes.extend_from_slice(&[0x83, 1, 0x58, 24]);
        bytes.extend_from_slice(&[byte; 24]);
        bytes.push(0x50);
        bytes.extend_from_slice(&[byte; 16]);
    }
    let plan = SessionCreationPlan::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(plan.store_id(), STORE);
    assert_eq!(plan.to_canonical_bytes(), bytes);
    for length in 0..bytes.len() {
        assert!(SessionCreationPlan::from_canonical_bytes(&bytes[..length]).is_err());
    }
    for position in [0, 1, 4] {
        let mut wrong = bytes.clone();
        wrong[position] ^= 1;
        assert!(SessionCreationPlan::from_canonical_bytes(&wrong).is_err());
    }
    let mut wrong = bytes.clone();
    wrong.splice(1..2, [0x18, 1]);
    assert!(SessionCreationPlan::from_canonical_bytes(&wrong).is_err());
    bytes.push(0);
    assert!(SessionCreationPlan::from_canonical_bytes(&bytes).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn plan_preparation_keeps_each_ciphertext_prefix_and_never_reads_or_commits_the_repository() {
    for remaining in [0, 1] {
        let repository = TestRepository::default();
        let probe = Rc::new(Probe::default());
        let mut creation = pending(repository.clone(), &probe);
        assert_eq!(
            creation
                .prepare_plan(&mut FailAfter {
                    remaining,
                    entropy: Entropy(0x60)
                })
                .err(),
            Some(IntentError::Crypto(CryptoError::EntropyUnavailable))
        );
        let plan = creation.prepare_plan(&mut Entropy(0x80)).unwrap();
        let repeated = creation.prepare_plan(&mut NeverEntropy).unwrap();
        assert_eq!(plan.to_canonical_bytes(), repeated.to_canonical_bytes());
        assert_eq!((probe.reads.get(), probe.recoveries.get()), (0, 0));
        assert!(probe.attempts.borrow().is_empty());
        assert!(repository.records.borrow().is_empty());
        let (_, values) = unpack(&plan.to_canonical_bytes());
        assert_eq!(
            values[0].nonce,
            ObjectNonce::from_bytes([if remaining == 0 { 0x80 } else { 0x60 }; 24])
        );
        let session = creation.finish(&mut Entropy(0x90)).unwrap();
        session.kernel().unwrap();
        let attempts = probe.attempts.borrow();
        assert_eq!(attempts.len(), 1);
        for (write, expected) in attempts[0].iter().zip(values) {
            assert_eq!(write.2, expected);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_plan_resume_reconciles_both_commit_outcomes_without_a_new_ciphertext_or_commit_path() {
    for committed in [false, true] {
        let repository = TestRepository::default();
        let probe = Rc::new(Probe::default());
        let mut creation = pending(repository.clone(), &probe);
        let saved = creation
            .prepare_plan(&mut Entropy(0x60))
            .unwrap()
            .to_canonical_bytes();
        probe.fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        let failure = creation.finish(&mut NeverEntropy).err().unwrap();
        let mut creation = failure.into_creation();
        assert_eq!(
            creation.prepare_plan(&mut NeverEntropy).err(),
            Some(IntentError::InvalidSessionState)
        );
        drop(creation);
        let original = probe.attempts.borrow()[0].clone();
        let cold = Rc::new(Probe::default());
        let resumed = ResourceSession::resume_protected_creation(
            Tracked {
                inner: repository.clone(),
                probe: cold.clone(),
            },
            ProtectedStoreKey::system_software(STORE, store_key()),
            SessionCreationPlan::from_canonical_bytes(&saved).unwrap(),
        )
        .unwrap();
        assert_eq!((cold.reads.get(), cold.recoveries.get()), (0, 0));
        assert!(cold.attempts.borrow().is_empty());
        let session = resumed.finish(&mut Entropy(0x90)).unwrap();
        session.kernel().unwrap();
        assert_eq!(cold.attempts.borrow().len(), usize::from(!committed));
        if !committed {
            assert_eq!(cold.attempts.borrow()[0], original);
        }
        for (key, _, value) in original {
            assert_eq!(repository.records.borrow()[&key].value, value);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_plans_fail_before_repository_io_and_cannot_later_be_used_as_fresh_creation() {
    let source = TestRepository::default();
    let probe = Rc::new(Probe::default());
    let mut creation = pending(source, &probe);
    let saved = creation
        .prepare_plan(&mut Entropy(0x60))
        .unwrap()
        .to_canonical_bytes();
    for tamper in 0..6 {
        let (mut store, mut values) = unpack(&saved);
        let key = if tamper == 1 {
            LocalStoreKey::from_bytes([0x43; 32])
        } else {
            store_key()
        };
        match tamper {
            0 => store = LocalStoreId::from_bytes([0x44; 32]),
            1 => {}
            2 => values.swap(0, 1),
            3 => values[0].ciphertext[0] ^= 1,
            4 | 5 => {
                let purpose = if tamper == 4 {
                    LocalRecordPurpose::StoreCheck
                } else {
                    LocalRecordPurpose::SessionFrontier
                };
                let record = if tamper == 4 {
                    LocalRecordId::from_bytes([0; 32])
                } else {
                    store_key().record_id(STORE, purpose, b"session-frontier-v1")
                };
                values[tamper - 4] = seal_local_record(
                    &store_key(),
                    LocalRecordBinding {
                        store: STORE,
                        record,
                        revision: RecordRevision::FIRST,
                        purpose,
                    },
                    b"valid AEAD does not make this the required initial plaintext",
                    &mut Entropy(0xa0),
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        let probe = Rc::new(Probe::default());
        let failure = ResourceSession::resume_creation(
            Tracked {
                inner: TestRepository::default(),
                probe: probe.clone(),
            },
            STORE,
            key,
            repack(store, values),
        )
        .err()
        .unwrap();
        let error = failure.error().clone();
        if matches!(tamper, 0 | 4 | 5) {
            assert_eq!(error, IntentError::InvalidStore);
        } else {
            assert!(matches!(error, IntentError::Crypto(_)));
        }
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert_eq!(failure.error(), &error);
        assert_eq!((probe.reads.get(), probe.recoveries.get()), (0, 0));
        assert!(probe.attempts.borrow().is_empty());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_valid_old_plan_cannot_replace_other_initial_ciphertexts_or_an_advanced_frontier() {
    for changed in [false, true] {
        let repository = TestRepository::default();
        let probe = Rc::new(Probe::default());
        let mut creation = pending(TestRepository::default(), &probe);
        let saved = creation
            .prepare_plan(&mut Entropy(0x60))
            .unwrap()
            .to_canonical_bytes();
        drop(
            ResourceSession::create(
                repository.clone(),
                STORE,
                store_key(),
                &mut Entropy(if changed { 0x60 } else { 0x70 }),
            )
            .unwrap(),
        );
        if changed {
            let mut records = repository.records.borrow_mut();
            for (key, record) in &mut *records {
                if *key != LocalRecordId::from_bytes([0; 32]) {
                    record.revision = RecordRevision::from_u64(2).unwrap();
                }
            }
        }
        let before = repository.records.borrow().clone();
        let probe = Rc::new(Probe::default());
        let resumed = ResourceSession::resume_creation(
            Tracked {
                inner: repository.clone(),
                probe: probe.clone(),
            },
            STORE,
            store_key(),
            SessionCreationPlan::from_canonical_bytes(&saved).unwrap(),
        )
        .unwrap();
        let failure = resumed.finish(&mut NeverEntropy).err().unwrap();
        assert_eq!(failure.error(), &IntentError::InvalidStore);
        assert_eq!(*repository.records.borrow(), before);
        assert!(probe.attempts.borrow().is_empty());
    }
}
