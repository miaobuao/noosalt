use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{
    HostError, HostLockState, IntentError, KeyHostError, ProtectedStoreKey, ResourceHost,
};
use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningPurpose, EntropySource, EntropyUnavailable,
    LocalStoreKey,
};
use protocol_types::{DeviceId, Ed25519Signature, LocalRecordId, LocalStoreId};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{Caller, RuleError};

use crate::support;
use support::*;

#[cfg(target_os = "linux")]
#[path = "host/durable.rs"]
mod durable;
#[path = "host/faults.rs"]
mod faults;

#[derive(Default)]
struct Accesses {
    recoveries: Cell<u64>,
    reads: Cell<u64>,
    commits: Cell<u64>,
}

impl Accesses {
    fn snapshot(&self) -> (u64, u64, u64) {
        (self.recoveries.get(), self.reads.get(), self.commits.get())
    }
}

struct CountRepository<R> {
    inner: R,
    accesses: Rc<Accesses>,
}

impl<R: Repository> Repository for CountRepository<R> {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.accesses
            .recoveries
            .set(self.accesses.recoveries.get() + 1);
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.accesses.reads.set(self.accesses.reads.get() + 1);
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.accesses.commits.set(self.accesses.commits.get() + 1);
        self.inner.commit(transaction)
    }
}

struct FailAfter {
    remaining: usize,
    entropy: Entropy,
}

impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.remaining == 0 {
            return Err(EntropyUnavailable);
        }
        self.remaining -= 1;
        self.entropy.fill_256_bits(output)
    }
}

struct SignProbe<'a> {
    key: &'a dyn DeviceSigner,
    calls: Cell<u64>,
    enabled: bool,
}

impl DeviceSigner for SignProbe<'_> {
    fn device_id(&self) -> DeviceId {
        self.key.device_id()
    }

    fn sign_device(
        &self,
        purpose: DeviceSigningPurpose,
        body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        if !self.enabled {
            return Err(CryptoError::InvalidSignature);
        }
        self.key.sign_device(purpose, body)
    }
}

fn unlock<R: Repository>(host: &mut ResourceHost<R>, actor: &Actor, seed: u8) -> Caller {
    let attempt = host.begin_unlock(actor.subject).unwrap();
    host.complete_protected_unlock(
        attempt,
        ProtectedStoreKey::system_software(STORE, store_key()),
        &actor.device,
        &mut Entropy(seed),
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn platform_binding_and_stale_attempts_are_rejected_before_any_repository_io_or_entropy() {
    let alice = Actor::new(10);
    let accesses = Rc::new(Accesses::default());
    let (session, _) = setup_repository_ready(
        CountRepository {
            inner: TestRepository::default(),
            accesses: accesses.clone(),
        },
        &[&alice],
        0xf0,
    );
    let reference = alice.reference(session.kernel().unwrap());
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    let before = accesses.snapshot();
    let mut entropy = FailAfter {
        remaining: 0,
        entropy: Entropy(0x80),
    };
    let other = LocalStoreId::from_bytes([0x43; 32]);
    let signing = SignProbe {
        key: &alice.device,
        calls: Cell::new(0),
        enabled: false,
    };
    for kind in 0..3 {
        let old = host.begin_unlock(alice.subject).unwrap();
        let attempt = host.begin_unlock(alice.subject).unwrap();
        let key = ProtectedStoreKey::system_software(other, store_key());
        let result = match kind {
            0 => host
                .complete_protected_unlock(attempt, key, &signing, &mut entropy)
                .map(|_| ()),
            1 => host
                .complete_protected_local_unlock(attempt, key, &mut entropy)
                .map(|_| ()),
            _ => host
                .complete_protected_local_work_unlock(attempt, key, reference, &mut entropy)
                .map(|_| ()),
        };
        assert_eq!(result, Err(HostError::KeyHost(KeyHostError::WrongStore)));
        assert!(matches!(
            host.complete_protected_local_unlock(
                old,
                ProtectedStoreKey::system_software(other, store_key()),
                &mut entropy
            ),
            Err(HostError::StaleUnlock)
        ));
        let attempt = host.begin_unlock(alice.subject).unwrap();
        host.cancel_unlock(&attempt).unwrap();
        let key = ProtectedStoreKey::system_software(STORE, store_key());
        let result = match kind {
            0 => host
                .complete_protected_unlock(attempt, key, &signing, &mut entropy)
                .map(|_| ()),
            1 => host
                .complete_protected_local_unlock(attempt, key, &mut entropy)
                .map(|_| ()),
            _ => host
                .complete_protected_local_work_unlock(attempt, key, reference, &mut entropy)
                .map(|_| ()),
        };
        assert_eq!(result, Err(HostError::StaleUnlock));
        assert_eq!(host.lock_state(), HostLockState::Locked);
        assert_eq!(accesses.snapshot(), before);
        assert_eq!(signing.calls.get(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn settled_lock_drops_the_live_session_without_io_and_reopen_reauthorizes_new_capabilities() {
    let alice = Actor::new(10);
    let accesses = Rc::new(Accesses::default());
    let repository = TestRepository::default();
    let (session, _) = setup_repository_ready(
        CountRepository {
            inner: repository.clone(),
            accesses: accesses.clone(),
        },
        &[&alice],
        0xf0,
    );
    let old_caller = alice.caller(session.kernel().unwrap());
    let old_read = session
        .kernel()
        .unwrap()
        .open_read(&old_caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let mut host = ResourceHost::from_session(session);
    assert_eq!(host.store_id(), STORE);
    assert_eq!(host.lock_state(), HostLockState::Unlocked);
    assert!(matches!(
        host.begin_unlock(alice.subject),
        Err(HostError::AlreadyUnlocked)
    ));
    assert_eq!(
        host.finish_lock(&mut Entropy(0x80)),
        Err(HostError::NotLocked)
    );
    let before = accesses.snapshot();
    let records = repository.records.borrow().clone();
    assert_eq!(host.lock(), Ok(HostLockState::Locked));
    assert_eq!(host.lock(), Ok(HostLockState::Locked));
    assert_eq!(
        host.finish_lock(&mut Entropy(0x81)),
        Ok(HostLockState::Locked)
    );
    assert_eq!(accesses.snapshot(), before);
    assert!(matches!(host.session(), Err(HostError::Locked)));
    assert!(matches!(host.session_mut(), Err(HostError::Locked)));
    let caller = unlock(&mut host, &alice, 0x90);
    let kernel = host.session().unwrap().kernel().unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(kernel.caller_subject(&caller), Ok(alice.subject));
    assert_eq!(
        kernel.caller_subject(&old_caller),
        Err(RuleError::StaleGeneration)
    );
    assert!(matches!(
        kernel.file_history(&old_read),
        Err(RuleError::StaleGeneration)
    ));
    assert_eq!(*repository.records.borrow(), records);
    assert_eq!(accesses.commits.get(), before.2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn late_superseded_cancelled_and_foreign_unlocks_do_no_io_entropy_or_signing() {
    let alice = Actor::new(10);
    let accesses = Rc::new(Accesses::default());
    let (session, _) = setup_repository_ready(
        CountRepository {
            inner: TestRepository::default(),
            accesses: accesses.clone(),
        },
        &[&alice],
        0xf0,
    );
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    let signer = SignProbe {
        key: &alice.device,
        calls: Cell::new(0),
        enabled: false,
    };
    let mut entropy = Entropy(0x80);
    let before = accesses.snapshot();
    for cancelled in [false, true] {
        let attempt = host.begin_unlock(alice.subject).unwrap();
        assert_eq!(attempt.store_id(), STORE);
        assert_eq!(attempt.subject(), alice.subject);
        if cancelled {
            host.cancel_unlock(&attempt).unwrap();
        } else {
            host.lock().unwrap();
        }
        assert!(matches!(
            host.complete_unlock(attempt, store_key(), &signer, &mut entropy),
            Err(HostError::StaleUnlock)
        ));
    }
    let previous = host.begin_unlock(alice.subject).unwrap();
    let current = host.begin_unlock(alice.subject).unwrap();
    assert_eq!(host.cancel_unlock(&previous), Err(HostError::StaleUnlock));
    assert!(matches!(
        host.complete_unlock(previous, store_key(), &signer, &mut entropy),
        Err(HostError::StaleUnlock)
    ));
    for store in [STORE, LocalStoreId::from_bytes([0xff; 32])] {
        let mut other = ResourceHost::new(TestRepository::default(), store);
        let foreign = other.begin_unlock(alice.subject).unwrap();
        assert!(matches!(
            host.complete_unlock(foreign, store_key(), &signer, &mut entropy),
            Err(HostError::StaleUnlock)
        ));
    }
    assert_eq!(accesses.snapshot(), before);
    assert_eq!(entropy.0, 0x80);
    assert_eq!(signer.calls.get(), 0);
    host.complete_unlock(current, store_key(), &alice.device, &mut entropy)
        .unwrap();
    assert_eq!(host.lock_state(), HostLockState::Unlocked);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn failed_unlocks_drop_the_supplied_key_and_keep_the_writer_for_a_fresh_attempt() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (session, _) = setup_ready(&[&alice]);
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    for remaining in 0..4 {
        let attempt = host.begin_unlock(alice.subject).unwrap();
        assert!(matches!(
            host.complete_unlock(
                attempt,
                store_key(),
                &alice.device,
                &mut FailAfter {
                    remaining,
                    entropy: Entropy(0x90),
                }
            ),
            Err(HostError::Session(_))
        ));
        assert_eq!(host.lock_state(), HostLockState::Locked);
    }
    let attempt = host.begin_unlock(alice.subject).unwrap();
    assert!(matches!(
        host.complete_unlock(
            attempt,
            LocalStoreKey::from_bytes([0; 32]),
            &alice.device,
            &mut Entropy(0xa0)
        ),
        Err(HostError::Session(IntentError::Crypto(
            CryptoError::AuthenticationFailed
        )))
    ));
    let attempt = host.begin_unlock(alice.subject).unwrap();
    assert!(matches!(
        host.complete_unlock(attempt, store_key(), &bob.device, &mut Entropy(0xb0)),
        Err(HostError::Session(IntentError::Rule(
            RuleError::WrongSubject
        )))
    ));
    let signer = SignProbe {
        key: &alice.device,
        calls: Cell::new(0),
        enabled: false,
    };
    let attempt = host.begin_unlock(alice.subject).unwrap();
    assert!(matches!(
        host.complete_unlock(attempt, store_key(), &signer, &mut Entropy(0xc0)),
        Err(HostError::Session(IntentError::Rule(RuleError::Crypto(
            CryptoError::InvalidSignature
        ))))
    ));
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(host.lock_state(), HostLockState::Locked);
    unlock(&mut host, &alice, 0xd0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn locking_and_failed_unlocks_preserve_known_frontiers_without_persisting_capabilities() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for failed_authentication in [false, true] {
        let repository = TestRepository::default();
        let (mut session, manager) =
            setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
        let old = repository.records.borrow().clone();
        set_member(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(replica_kernel::authority::Role::Viewer),
            vec![],
            1,
        );
        let current = repository.records.borrow().clone();
        let mut host = if failed_authentication {
            drop(session);
            let mut host = ResourceHost::new(repository.clone(), STORE);
            let attempt = host.begin_unlock(alice.subject).unwrap();
            assert!(matches!(
                host.complete_unlock(attempt, store_key(), &bob.device, &mut Entropy(0x80)),
                Err(HostError::Session(IntentError::Rule(
                    RuleError::WrongSubject
                )))
            ));
            host
        } else {
            let mut host = ResourceHost::from_session(session);
            host.lock().unwrap();
            host
        };
        *repository.records.borrow_mut() = old;
        let attempt = host.begin_unlock(alice.subject).unwrap();
        assert!(matches!(
            host.complete_unlock(attempt, store_key(), &alice.device, &mut Entropy(0x90)),
            Err(HostError::Session(IntentError::Repository(
                RepositoryError::Corrupt
            )))
        ));
        assert_eq!(host.lock_state(), HostLockState::Locked);
        *repository.records.borrow_mut() = current;
        unlock(&mut host, &alice, 0xa0);
    }
}
