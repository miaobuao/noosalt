use super::*;

use protocol_crypto::{ManagementSigner, ManagementSigningKey};
use protocol_types::ManagementKeyId;
use protocol_types::control::ControlScope;
use replica_kernel::ControlTransition;
use replica_kernel::authority::{DomainChange, Role};

struct OneSignature<'a> {
    key: &'a ManagementSigningKey,
    calls: Cell<u64>,
}

impl ManagementSigner for OneSignature<'_> {
    fn scope(&self) -> ControlScope {
        self.key.scope()
    }
    fn public_key(&self) -> ManagementKeyId {
        self.key.public_key()
    }
    fn sign_control(&self, body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(self.calls.get(), 1, "recovery must not sign again");
        self.key.sign_control(body)
    }
    fn prove_possession(&self, body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        self.key.prove_possession(body)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lock_retains_uncertain_denials_and_exact_signed_results_until_the_original_commit_recovers() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    // Result, journal and frontier encryption, then both uncertain IO outcomes.
    for failure in 0..5 {
        let fault = Rc::new(Cell::new(None));
        let repository = TestRepository::default();
        let (mut session, manager) = setup_repository_ready(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        set_member_ready(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(Role::Editor),
            vec![],
            1,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let expected = domain_record(
            session.kernel().unwrap(),
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: None,
            },
            vec![],
            2,
        );
        let signer = OneSignature {
            key: &manager,
            calls: Cell::new(0),
        };
        let error = if failure < 3 {
            session
                .issue_domain_control(
                    &caller,
                    expected.request.clone(),
                    &signer,
                    &mut FailAfter {
                        remaining: failure,
                        entropy: Entropy(0x60),
                    },
                )
                .unwrap_err()
        } else {
            fault.set(Some(if failure == 3 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            session
                .issue_domain_control(
                    &caller,
                    expected.request.clone(),
                    &signer,
                    &mut Entropy(0x60),
                )
                .unwrap_err()
        };
        assert!(matches!(
            error,
            IntentError::Crypto(CryptoError::EntropyUnavailable) | IntentError::Repository(_)
        ));
        assert_eq!(signer.calls.get(), 1);
        let mut host = ResourceHost::from_session(session);
        assert_eq!(host.lock(), Ok(HostLockState::LockedPendingCleanup));
        assert!(matches!(host.session_mut(), Err(HostError::Locked)));
        assert!(matches!(
            host.begin_unlock(alice.subject),
            Err(HostError::CleanupRequired)
        ));
        assert!(
            host.finish_lock(&mut FailAfter {
                remaining: 0,
                entropy: Entropy(0x70)
            })
            .is_err()
        );
        assert_eq!(host.lock_state(), HostLockState::LockedPendingCleanup);
        fault.set(Some(Fault::RecoveryBarrier));
        assert_eq!(
            host.finish_lock(&mut Entropy(0x80)),
            Err(HostError::Session(IntentError::Repository(
                RepositoryError::Unavailable
            )))
        );
        assert_eq!(host.lock_state(), HostLockState::LockedPendingCleanup);
        assert_eq!(
            host.finish_lock(&mut Entropy(0x90)),
            Ok(HostLockState::Locked)
        );
        let before = repository.records.borrow().clone();
        let caller = unlock(&mut host, &alice, 0xa0);
        let session = host.session_mut().unwrap();
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .can_read(bob.subject.user),
            Err(RuleError::NotAuthorized)
        );
        assert_eq!(
            session.issue_domain_control(
                &caller,
                expected.request.clone(),
                &signer,
                &mut FailAfter {
                    remaining: 0,
                    entropy: Entropy(0xb0),
                }
            ),
            Ok(expected)
        );
        assert_eq!(signer.calls.get(), 1);
        assert_eq!(*repository.records.borrow(), before);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lock_recovers_private_pending_metadata_and_original_protection_without_a_shutdown_journal() {
    let alice = Actor::new(10);
    for committed in [false, true] {
        let fault = Rc::new(Cell::new(None));
        let repository = TestRepository::default();
        let (mut session, _) = setup_repository_ready(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let fact = file(session.kernel().unwrap(), &alice, vec![], 1);
        let prepared = session
            .kernel()
            .unwrap()
            .prepare_admission(&caller, &fact)
            .unwrap();
        let before = repository.records.borrow().len();
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert!(
            session
                .commit_admission(prepared, &mut Entropy(0x60))
                .is_err()
        );
        let mut host = ResourceHost::from_session(session);
        assert_eq!(host.lock(), Ok(HostLockState::LockedPendingCleanup));
        assert_eq!(
            host.finish_lock(&mut Entropy(0x80)),
            Ok(HostLockState::Locked)
        );
        assert_eq!(repository.records.borrow().len(), before + 1);
        let caller = unlock(&mut host, &alice, 0x90);
        let session = host.session().unwrap();
        let read = session
            .kernel()
            .unwrap()
            .open_read(&caller, DOMAIN, RESOURCE, &[])
            .unwrap();
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .read_fact(&read, fact.id())
                .unwrap(),
            &fact
        );
        assert!(
            session
                .retention()
                .unwrap()
                .is_protected(match &fact.body().metadata {
                    replica_kernel::files::ResourceMetadata::File(version) =>
                        version.content.root_id(),
                    _ => unreachable!(),
                })
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lock_after_retirement_cannot_be_undone_by_the_old_devices_successful_platform_unseal() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let next = protocol_crypto::DeviceSigningKey::generate(&mut Entropy(0x60)).unwrap();
    let subject = replica_kernel::Subject {
        user: alice.subject.user,
        device: next.device_id(),
    };
    let manager =
        ManagementSigningKey::generate(ControlScope::User(subject.user), &mut Entropy(0x61))
            .unwrap();
    let record = user_record(
        &alice,
        alice.genesis.id(),
        replica_kernel::identity::DeviceChanges {
            enroll: vec![
                replica_kernel::identity::DeviceRegistration::sign(
                    subject.user,
                    protocol_types::EndpointId::from_bytes([0x62; 32]),
                    [0x63; 32],
                    &next,
                )
                .unwrap(),
            ],
            retire: protocol_types::CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(replica_kernel::Appointment::new(1, subject, &manager).unwrap()),
        },
        1,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(record)),
            &mut Entropy(0x70),
        )
        .unwrap();
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    let attempt = host.begin_unlock(alice.subject).unwrap();
    assert!(matches!(
        host.complete_unlock(attempt, store_key(), &alice.device, &mut Entropy(0x80)),
        Err(HostError::Session(IntentError::Rule(
            RuleError::DeviceRetired
        )))
    ));
    assert_eq!(host.lock_state(), HostLockState::Locked);
    let attempt = host.begin_unlock(subject).unwrap();
    let caller = host
        .complete_unlock(attempt, store_key(), &next, &mut Entropy(0x90))
        .unwrap();
    assert_eq!(
        host.session()
            .unwrap()
            .kernel()
            .unwrap()
            .caller_subject(&caller),
        Ok(subject)
    );
}
