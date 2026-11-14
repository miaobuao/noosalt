use super::*;
use resource_crypto::CryptoError;
use resource_types::local::{LocalRecordBinding, LocalRecordPurpose, RecordRevision};

fn key_binding(actor: &Actor) -> PrivateKeyBinding {
    PrivateKeyBinding {
        subject: actor.subject,
        key: actor.device.local_key_id(),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn initialization_keys_control_and_effects_recover_atomically_at_every_encryption_and_commit_seam()
{
    let alice = Actor::new(10);
    for failure in 0..7 {
        let repository = TestRepository::default();
        let fault = Rc::new(Cell::new(None));
        let mut session = ResourceSession::create(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        let before = repository.records.borrow().clone();
        let error = if failure < 5 {
            session
                .initialize_user_with_keys(
                    &alice.genesis,
                    alice.subject.user,
                    IDENTITY_PROFILE,
                    user_keys(&alice),
                    &mut FailAfter {
                        remaining: failure,
                        entropy: Entropy(0x50),
                    },
                )
                .unwrap_err()
        } else {
            fault.set(Some(if failure == 5 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            session
                .initialize_user_with_keys(
                    &alice.genesis,
                    alice.subject.user,
                    IDENTITY_PROFILE,
                    user_keys(&alice),
                    &mut Entropy(0x50),
                )
                .unwrap_err()
        };
        assert!(matches!(
            error,
            IntentError::Crypto(CryptoError::EntropyUnavailable) | IntentError::Repository(_)
        ));
        if failure < 3 {
            assert_eq!(*repository.records.borrow(), before);
            assert_eq!(
                session.kernel().unwrap().identity(alice.subject.user).err(),
                Some(RuleError::NotAuthorized)
            );
            initialize(&mut session, &alice, &mut Entropy(0x60));
        } else {
            let mut host = ResourceHost::from_session(session);
            assert_eq!(host.lock(), Ok(HostLockState::LockedPendingCleanup));
            assert_eq!(
                host.finish_lock(&mut Entropy(0x70)),
                Ok(HostLockState::Locked)
            );
            let attempt = host.begin_unlock(alice.subject).unwrap();
            host.complete_local_unlock(attempt, store_key(), &mut Entropy(0x80))
                .unwrap();
            assert_eq!(repository.records.borrow().len(), before.len() + 4);
            continue;
        }
        assert_eq!(repository.records.borrow().len(), before.len() + 4);
        let mut host = ResourceHost::from_session(session);
        host.lock().unwrap();
        let attempt = host.begin_unlock(alice.subject).unwrap();
        host.complete_local_unlock(attempt, store_key(), &mut Entropy(0x80))
            .unwrap();
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn acknowledged_key_rows_cannot_disappear_change_purpose_or_substitute_their_revision_on_recovery()
{
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (session, _) = local_setup(repository.clone(), &[&alice]);
    let saved = repository.records.borrow().clone();
    drop(session);
    let binding = key_binding(&alice);
    let key = store_key().record_id(
        STORE,
        LocalRecordPurpose::SoftwarePrivateKey,
        &binding.to_canonical_bytes(),
    );
    for fault in 0..4 {
        *repository.records.borrow_mut() = saved.clone();
        match fault {
            0 => {
                repository.records.borrow_mut().remove(&key);
            }
            1 => {
                repository
                    .records
                    .borrow_mut()
                    .get_mut(&key)
                    .unwrap()
                    .value
                    .ciphertext[0] ^= 1
            }
            2 => {
                repository
                    .records
                    .borrow_mut()
                    .get_mut(&key)
                    .unwrap()
                    .revision = RecordRevision::from_u64(2).unwrap()
            }
            _ => {
                let record = &saved[&key].value;
                let plaintext = resource_crypto::open_local_record(
                    &store_key(),
                    LocalRecordBinding {
                        store: STORE,
                        record: key,
                        revision: RecordRevision::FIRST,
                        purpose: LocalRecordPurpose::SoftwarePrivateKey,
                    },
                    record,
                )
                .unwrap();
                repository.records.borrow_mut().get_mut(&key).unwrap().value =
                    resource_crypto::seal_local_record(
                        &store_key(),
                        LocalRecordBinding {
                            store: STORE,
                            record: key,
                            revision: RecordRevision::FIRST,
                            purpose: LocalRecordPurpose::DomainPhaseSecret,
                        },
                        plaintext.as_bytes(),
                        &mut Entropy(0x90),
                    )
                    .unwrap();
            }
        }
        let mut host = ResourceHost::new(repository.clone(), STORE);
        let attempt = host.begin_unlock(alice.subject).unwrap();
        assert!(
            host.complete_local_unlock(attempt, store_key(), &mut Entropy(0xa0))
                .is_err()
        );
        assert_eq!(host.lock_state(), HostLockState::Locked);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cached_management_material_recovers_original_ciphertext_after_uncertainty_and_never_grants_a_term()
 {
    let alice = Actor::new(10);
    for committed in [false, true] {
        let repository = TestRepository::default();
        let fault = Rc::new(Cell::new(None));
        let (mut session, _) = local_setup(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice],
        );
        let caller = alice.caller(session.kernel().unwrap());
        let key = ManagementSigningKey::generate(
            ControlScope::Domain(AccessDomainId::from_bytes([0xfe; 32])),
            &mut Entropy(0x80),
        )
        .unwrap();
        let binding = PrivateKeyBinding {
            subject: alice.subject,
            key: key.local_key_id(),
        };
        let locator = store_key().record_id(
            STORE,
            LocalRecordPurpose::SoftwarePrivateKey,
            &binding.to_canonical_bytes(),
        );
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert!(
            session
                .cache_local_private_key(&caller, &key, &mut Entropy(0x81))
                .is_err()
        );
        let sealed = repository.records.borrow().get(&locator).cloned();
        let mut host = ResourceHost::from_session(session);
        host.lock().unwrap();
        host.finish_lock(&mut Entropy(0x90)).unwrap();
        if let Some(sealed) = sealed {
            assert_eq!(repository.records.borrow()[&locator], sealed);
        }
        let attempt = host.begin_unlock(alice.subject).unwrap();
        let caller = host
            .complete_local_unlock(attempt, store_key(), &mut Entropy(0xa0))
            .unwrap();
        let session = host.session_mut().unwrap();
        assert_eq!(
            session
                .cache_local_private_key(&caller, &key, &mut no_entropy())
                .unwrap()
                .binding,
            binding
        );
        assert!(
            session
                .kernel()
                .unwrap()
                .authority(AccessDomainId::from_bytes([0xfe; 32]))
                .is_err()
        );
    }
}
