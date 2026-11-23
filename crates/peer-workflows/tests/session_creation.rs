use std::cell::{Cell, RefCell};
use std::rc::Rc;

use peer_workflows::{IntentError, ProtectedStoreKey, ResourceSession, SessionCreation};
use protocol_crypto::{CryptoError, EntropySource, EntropyUnavailable};
use protocol_types::LocalRecordId;
use protocol_types::cipher::ObjectNonce;
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use replica_kernel::RuleError;
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::retention::RetentionError;

use crate::support;
use support::*;

#[path = "session_creation/plan.rs"]
mod plan;

#[cfg(target_os = "linux")]
#[path = "session_creation/durable.rs"]
mod durable;

type Effect = (
    LocalRecordId,
    Option<RecordRevision>,
    EncryptedLocalRecordV1,
);

#[derive(Default)]
struct Probe {
    attempts: RefCell<Vec<Vec<Effect>>>,
    reads: Cell<u64>,
    recoveries: Cell<u64>,
    fault: Cell<Option<Fault>>,
    fail_read: Cell<bool>,
}

struct Tracked<R> {
    inner: R,
    probe: Rc<Probe>,
}

impl<R: Repository> Repository for Tracked<R> {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.probe.recoveries.set(self.probe.recoveries.get() + 1);
        if matches!(self.probe.fault.get(), Some(Fault::RecoveryBarrier)) {
            self.probe.fault.take();
            return Err(RepositoryError::Unavailable);
        }
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.probe.reads.set(self.probe.reads.get() + 1);
        if self.probe.fail_read.replace(false) {
            return Err(RepositoryError::Unavailable);
        }
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        assert!(transaction.require_empty);
        self.probe.attempts.borrow_mut().push(
            transaction
                .writes
                .iter()
                .map(|write| (write.key, write.expected, write.value.clone()))
                .collect(),
        );
        match self.probe.fault.take() {
            Some(Fault::BeforeCommit) => Err(RepositoryError::Unavailable),
            Some(Fault::AfterCommit) => {
                self.inner.commit(transaction)?;
                Err(RepositoryError::OutcomeUnknown)
            }
            Some(Fault::RecoveryBarrier) => panic!("recovery must run before another commit"),
            None => self.inner.commit(transaction),
        }
    }
}

struct FailAfter {
    remaining: usize,
    entropy: Entropy,
}
impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, bytes: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.remaining == 0 {
            return Err(EntropyUnavailable);
        }
        self.remaining -= 1;
        self.entropy.fill_256_bits(bytes)
    }
}

struct NeverEntropy;
impl EntropySource for NeverEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("uncertain or inconsistent creation must not reach session restoration")
    }
}

fn pending<R: Repository>(inner: R, probe: &Rc<Probe>) -> SessionCreation<Tracked<R>> {
    ResourceSession::prepare_protected_creation(
        Tracked {
            inner,
            probe: probe.clone(),
        },
        ProtectedStoreKey::system_software(STORE, store_key()),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn creation_retains_each_prepared_prefix_and_exact_committed_effects_across_every_entropy_boundary()
{
    // Two initial ciphertexts, then the existing kernel/retention restoration.
    for remaining in 0..6 {
        let repository = TestRepository::default();
        let probe = Rc::new(Probe::default());
        let creation = pending(repository.clone(), &probe);
        assert_eq!(creation.store_id(), STORE);
        assert!(probe.attempts.borrow().is_empty());
        assert_eq!((probe.reads.get(), probe.recoveries.get()), (0, 0));
        let failure = creation
            .finish(&mut FailAfter {
                remaining,
                entropy: Entropy(0x60),
            })
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &match remaining {
                0 | 1 => IntentError::Crypto(CryptoError::EntropyUnavailable),
                2 | 4 => IntentError::Rule(RuleError::Crypto(CryptoError::EntropyUnavailable)),
                3 | 5 => IntentError::Retention(RetentionError::EntropyUnavailable),
                _ => unreachable!(),
            }
        );
        let before = repository.records.borrow().clone();
        assert_eq!(before.len(), if remaining < 2 { 0 } else { 2 });
        let session = failure.into_creation().finish(&mut Entropy(0x90)).unwrap();
        session.kernel().unwrap();
        let records = repository.records.borrow();
        assert_eq!(records.len(), 2);
        assert_eq!(probe.attempts.borrow().len(), 1);
        let nonce = if remaining == 0 { 0x90 } else { 0x60 };
        assert_eq!(
            records[&LocalRecordId::from_bytes([0; 32])].value.nonce,
            ObjectNonce::from_bytes([nonce; 24])
        );
        if remaining >= 2 {
            assert_eq!(*records, before);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn creation_reconciles_lost_receipts_before_retrying_the_exact_original_transaction() {
    for committed in [false, true] {
        let repository = TestRepository::default();
        let probe = Rc::new(Probe::default());
        probe.fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        let failure = pending(repository.clone(), &probe)
            .finish(&mut Entropy(0x60))
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            })
        );
        let before = repository.records.borrow().clone();
        assert_eq!(before.len(), if committed { 2 } else { 0 });
        probe.fault.set(Some(Fault::RecoveryBarrier));
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Repository(RepositoryError::Unavailable)
        );
        assert_eq!(probe.attempts.borrow().len(), 1);
        probe.fail_read.set(true);
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Repository(RepositoryError::Unavailable)
        );
        assert_eq!(probe.attempts.borrow().len(), 1);
        assert_eq!(*repository.records.borrow(), before);
        let session = failure.into_creation().finish(&mut Entropy(0x90)).unwrap();
        session.kernel().unwrap();
        let attempts = probe.attempts.borrow();
        assert_eq!(attempts.len(), if committed { 1 } else { 2 });
        if !committed {
            assert_eq!(attempts[0], attempts[1]);
        }
        for (key, expected, value) in &attempts[0] {
            assert_eq!(*expected, None);
            assert_eq!(repository.records.borrow()[key].value, *value);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn creation_never_repairs_known_missing_partial_substituted_or_revised_initial_records() {
    for change in 0..6 {
        let repository = TestRepository::default();
        let probe = Rc::new(Probe::default());
        probe.fault.set(Some(Fault::AfterCommit));
        let failure = pending(repository.clone(), &probe)
            .finish(&mut Entropy(0x60))
            .err()
            .unwrap();
        // Read both exact effects, then fail before building a live session.
        let failure = failure
            .into_creation()
            .finish(&mut FailAfter {
                remaining: 0,
                entropy: Entropy(0x80),
            })
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Rule(RuleError::Crypto(CryptoError::EntropyUnavailable))
        );
        let keys: Vec<_> = repository.records.borrow().keys().copied().collect();
        {
            let mut records = repository.records.borrow_mut();
            match change {
                0 => {
                    records.remove(&keys[0]);
                }
                1 => {
                    records.clear();
                }
                2 => {
                    records.get_mut(&keys[0]).unwrap().value.ciphertext[0] ^= 1;
                }
                3 => {
                    records.get_mut(&keys[1]).unwrap().revision =
                        RecordRevision::from_u64(2).unwrap();
                }
                4 | 5 => {
                    let alternate = TestRepository::default();
                    drop(
                        ResourceSession::create(
                            alternate.clone(),
                            STORE,
                            store_key(),
                            &mut Entropy(0x10),
                        )
                        .unwrap(),
                    );
                    for key in &keys[..if change == 4 { 1 } else { 2 }] {
                        records.insert(*key, alternate.records.borrow()[key].clone());
                    }
                }
                _ => unreachable!(),
            }
        }
        let before = repository.records.borrow().clone();
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert!(matches!(
            failure.error(),
            IntentError::InvalidStore | IntentError::Repository(RepositoryError::Corrupt)
        ));
        assert_eq!(probe.attempts.borrow().len(), 1);
        assert_eq!(*repository.records.borrow(), before);
        let error = failure.error().clone();
        let reads = probe.reads.get();
        repository.records.borrow_mut().clear();
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert_eq!(failure.error(), &error);
        assert_eq!(probe.reads.get(), reads);
        assert_eq!(probe.attempts.borrow().len(), 1);
        assert!(repository.records.borrow().is_empty());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn creation_keeps_contradictory_receipt_evidence_even_before_any_exact_record_was_observed() {
    let repository = TestRepository::default();
    let probe = Rc::new(Probe::default());
    probe.fault.set(Some(Fault::AfterCommit));
    let failure = pending(repository.clone(), &probe)
        .finish(&mut Entropy(0x60))
        .err()
        .unwrap();
    repository
        .records
        .borrow_mut()
        .get_mut(&LocalRecordId::from_bytes([0; 32]))
        .unwrap()
        .value
        .ciphertext[0] ^= 1;
    let failure = failure
        .into_creation()
        .finish(&mut NeverEntropy)
        .err()
        .unwrap();
    assert_eq!(failure.error(), &IntentError::InvalidStore);
    let reads = probe.reads.get();
    repository.records.borrow_mut().clear();
    let failure = failure
        .into_creation()
        .finish(&mut NeverEntropy)
        .err()
        .unwrap();
    assert_eq!(failure.error(), &IntentError::InvalidStore);
    assert_eq!(probe.reads.get(), reads);
    assert_eq!(probe.attempts.borrow().len(), 1);
    assert!(repository.records.borrow().is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn committed_creation_retries_failed_store_replay_without_replacing_initial_records() {
    let repository = TestRepository::default();
    let probe = Rc::new(Probe::default());
    probe.fail_read.set(true);
    let failure = pending(repository.clone(), &probe)
        .finish(&mut Entropy(0x60))
        .err()
        .unwrap();
    assert_eq!(
        failure.error(),
        &IntentError::Repository(RepositoryError::Unavailable)
    );
    let before = repository.records.borrow().clone();
    assert_eq!(before.len(), 2);
    let session = failure.into_creation().finish(&mut Entropy(0x90)).unwrap();
    session.kernel().unwrap();
    assert_eq!(*repository.records.borrow(), before);
    assert_eq!(probe.attempts.borrow().len(), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn creation_cannot_reinitialize_an_existing_or_unrecognized_repository() {
    for recognized in [false, true] {
        let repository = TestRepository::default();
        if recognized {
            drop(
                ResourceSession::create(repository.clone(), STORE, store_key(), &mut Entropy(0x10))
                    .unwrap(),
            );
        } else {
            repository.records.borrow_mut().insert(
                LocalRecordId::from_bytes([0xee; 32]),
                StoredRecord {
                    revision: RecordRevision::FIRST,
                    value: EncryptedLocalRecordV1 {
                        nonce: ObjectNonce::from_bytes([0xff; 24]),
                        ciphertext: vec![0xab; 16],
                    },
                },
            );
        }
        let before = repository.records.borrow().clone();
        let probe = Rc::new(Probe::default());
        let failure = pending(repository.clone(), &probe)
            .finish(&mut Entropy(0x60))
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &IntentError::Repository(RepositoryError::Conflict)
        );
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert_eq!(
            failure.error(),
            &if recognized {
                IntentError::InvalidStore
            } else {
                IntentError::Repository(RepositoryError::Conflict)
            }
        );
        assert_eq!(*repository.records.borrow(), before);
        let error = failure.error().clone();
        let attempts = probe.attempts.borrow().len();
        repository.records.borrow_mut().clear();
        let failure = failure
            .into_creation()
            .finish(&mut NeverEntropy)
            .err()
            .unwrap();
        assert_eq!(failure.error(), &error);
        assert_eq!(probe.attempts.borrow().len(), attempts);
        assert!(repository.records.borrow().is_empty());
    }
}
