use std::cell::RefCell;

use protocol_crypto::{DeviceSigner, DeviceSigningKey, DeviceSigningPurpose};
use protocol_types::fact::EncryptedFactMetadataV1;
use replica_kernel::files::SignedResourceFact;
use zeroize::Zeroizing;

use super::*;

struct OneShotSigner<'a> {
    key: &'a DeviceSigningKey,
    calls: Cell<usize>,
    original: RefCell<Option<SignedResourceFact>>,
}

impl DeviceSigner for OneShotSigner<'_> {
    fn device_id(&self) -> DeviceId {
        self.key.device_id()
    }

    fn sign_device(
        &self,
        purpose: DeviceSigningPurpose,
        body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        if self.calls.get() != 1 {
            return Err(CryptoError::InvalidSignature);
        }
        assert_eq!(purpose, DeviceSigningPurpose::ContentFact);
        let signature = self.key.sign_device(purpose, body)?;
        *self.original.borrow_mut() = Some(SignedResourceFact {
            encrypted: EncryptedFactMetadataV1::from_canonical_bytes(body).unwrap(),
            signature,
        });
        Ok(signature)
    }
}

struct FailAfter {
    remaining: usize,
    entropy: Entropy,
}

impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, bytes: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.remaining = self.remaining.checked_sub(1).ok_or(EntropyUnavailable)?;
        self.entropy.fill_256_bits(bytes)
    }
}

fn no_entropy() -> FailAfter {
    FailAfter {
        remaining: 0,
        entropy: Entropy(0x71),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn candidate_preparation_recovers_the_issued_original_at_every_encryption_and_commit_seam() {
    let alice = Actor::new(10);
    for seam in 0..5 {
        let repository = TestRepository::default();
        let fault = Rc::new(Cell::new(None));
        let (mut session, _) = setup_repository_ready(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let mut service = service();
        service
            .submit(
                &mut session,
                &caller,
                OPERATION,
                create(),
                &mut Entropy(0x60),
            )
            .unwrap();
        service
            .prepare(&mut session, &caller, OPERATION, &mut Entropy(0x61))
            .unwrap();
        let signer = OneShotSigner {
            key: &alice.device,
            calls: Cell::new(0),
            original: RefCell::new(None),
        };
        if seam == 0 {
            let records = repository.records.borrow().clone();
            assert!(matches!(
                service.prepare_admission(
                    &mut session,
                    &caller,
                    OPERATION,
                    &signer,
                    &mut no_entropy()
                ),
                Err(IntentError::Rule(RuleError::Crypto(
                    CryptoError::EntropyUnavailable
                )))
            ));
            assert_eq!(signer.calls.get(), 0);
            assert!(session.kernel().is_ok());
            assert_eq!(*repository.records.borrow(), records);
        }
        let result = if seam < 3 {
            service.prepare_admission(
                &mut session,
                &caller,
                OPERATION,
                &signer,
                &mut FailAfter {
                    remaining: seam + 1,
                    entropy: Entropy(0x71),
                },
            )
        } else {
            fault.set(Some(if seam == 3 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            service.prepare_admission(
                &mut session,
                &caller,
                OPERATION,
                &signer,
                &mut Entropy(0x71),
            )
        };
        let expected = if seam < 3 {
            IntentError::Crypto(CryptoError::EntropyUnavailable)
        } else {
            IntentError::Repository(if seam == 3 {
                RepositoryError::Unavailable
            } else {
                RepositoryError::OutcomeUnknown
            })
        };
        assert!(matches!(result, Err(error) if error == expected));
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        assert_eq!(
            service.observe(&session, &caller, OPERATION),
            Err(IntentError::RecoveryRequired)
        );
        assert_eq!(signer.calls.get(), 1);
        let original = signer.original.borrow().clone().unwrap();
        let bytes = Zeroizing::new(original.to_canonical_bytes());
        let key = operation_key(alice.subject, OPERATION);
        let before = repository.records.borrow()[&key].clone();

        // A cold process sees only the confirmed candidate, never a signature
        // inferred from a fixed plan. The deterministic model owns no writer.
        let cold =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90))
                .unwrap();
        let fresh = alice.caller(cold.kernel().unwrap());
        let candidate = service.reauthorize(&cold, &fresh, OPERATION);
        if seam == 4 {
            assert!(
                Zeroizing::new(candidate.unwrap().fact().original().to_canonical_bytes()) == bytes
            );
        } else {
            assert!(matches!(candidate, Err(IntentError::UnpreparedOperation)));
        }
        assert_eq!(cold.kernel().unwrap().retained_fact_count(), 0);
        drop(cold);

        session.recover(&mut Entropy(0xa0)).unwrap();
        let fresh = alice.caller(session.kernel().unwrap());
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
        assert_eq!(
            service.observe(&session, &fresh, OPERATION).unwrap().stage,
            FileOperationStage::Planned
        );
        let recovered = service.reauthorize(&session, &fresh, OPERATION).unwrap();
        assert!(Zeroizing::new(recovered.fact().original().to_canonical_bytes()) == bytes);
        let row = repository.records.borrow()[&key].clone();
        if seam != 0 {
            assert_eq!(row.value.nonce.as_bytes(), &[0x72; 24]);
        }
        if seam == 4 {
            assert_eq!(row, before);
        }
        let records = repository.records.borrow().clone();
        let retry = service
            .prepare_admission(&mut session, &fresh, OPERATION, &signer, &mut no_entropy())
            .unwrap();
        assert!(Zeroizing::new(retry.fact().original().to_canonical_bytes()) == bytes);
        assert_eq!(signer.calls.get(), 1);
        assert_eq!(*repository.records.borrow(), records);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn orphan_candidate_records_cannot_be_acknowledged_resigned_or_promoted_by_reading() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository_ready(repository.clone(), &[&alice], 0xf0);
    let caller = alice.caller(session.kernel().unwrap());
    let mut service = service();
    service
        .submit(
            &mut session,
            &caller,
            OPERATION,
            create(),
            &mut Entropy(0x60),
        )
        .unwrap();
    service
        .prepare(&mut session, &caller, OPERATION, &mut Entropy(0x61))
        .unwrap();
    let confirmed = repository.records.borrow().clone();
    service
        .prepare_admission(
            &mut session,
            &caller,
            OPERATION,
            &alice.device,
            &mut Entropy(0x71),
        )
        .unwrap();
    let key = operation_key(alice.subject, OPERATION);
    let orphan = repository.records.borrow()[&key].clone();
    drop(session.into_repository());
    *repository.records.borrow_mut() = confirmed;
    repository.records.borrow_mut().insert(key, orphan);
    let before = repository.records.borrow().clone();
    let mut session =
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    assert!(matches!(
        service.reauthorize(&session, &caller, OPERATION),
        Err(IntentError::InvalidSessionState)
    ));
    assert!(matches!(
        session.kernel(),
        Err(IntentError::RecoveryRequired)
    ));
    session.recover(&mut Entropy(0xa0)).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let signer = OneShotSigner {
        key: &alice.device,
        calls: Cell::new(1),
        original: RefCell::new(None),
    };
    assert!(matches!(
        service.prepare_admission(&mut session, &caller, OPERATION, &signer, &mut no_entropy()),
        Err(IntentError::InvalidSessionState)
    ));
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(*repository.records.borrow(), before);
}
