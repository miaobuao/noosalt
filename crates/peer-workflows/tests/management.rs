use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{
    CryptoError, DeviceSigningKey, EntropySource, EntropyUnavailable, ManagementSigner,
    ManagementSigningKey,
};
use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::local::LocalRecordPurpose;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::repository::Repository;
use replica_kernel::{
    Appointment, ControlRecord, ControlStatus, Request, RuleError, SignedRequest,
};

use crate::support;
use support::*;

#[cfg(target_os = "linux")]
#[path = "management/durable.rs"]
mod durable;

struct CountSigner<'a> {
    key: &'a ManagementSigningKey,
    calls: Cell<usize>,
    enabled: Cell<bool>,
}

impl<'a> CountSigner<'a> {
    fn new(key: &'a ManagementSigningKey) -> Self {
        Self {
            key,
            calls: Cell::new(0),
            enabled: Cell::new(true),
        }
    }
}

impl ManagementSigner for CountSigner<'_> {
    fn scope(&self) -> ControlScope {
        self.key.scope()
    }

    fn public_key(&self) -> ManagementKeyId {
        self.key.public_key()
    }

    fn sign_control(&self, body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        if !self.enabled.get() {
            return Err(CryptoError::InvalidSignature);
        }
        self.key.sign_control(body)
    }

    fn prove_possession(&self, body: &[u8]) -> Result<Ed25519Signature, CryptoError> {
        self.key.prove_possession(body)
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

fn enrollment(actor: &Actor, seed: u8) -> DeviceChanges {
    let key = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
    DeviceChanges {
        enroll: vec![
            DeviceRegistration::sign(
                actor.subject.user,
                EndpointId::from_bytes([seed; 32]),
                [seed; 32],
                &key,
            )
            .unwrap(),
        ],
        retire: CanonicalSet::new(vec![]),
        next_manager: None,
    }
}

fn user_request(
    session: &ResourceSession<impl Repository>,
    actor: &Actor,
    changes: DeviceChanges,
    nonce: u8,
) -> SignedRequest<DeviceChanges> {
    let kernel = session.kernel().unwrap();
    let identity = kernel.identity(actor.subject.user).unwrap();
    SignedRequest::sign(
        Request {
            scope: ControlScope::User(actor.subject.user),
            predecessor: identity.current_control().unwrap(),
            term: identity.manager().unwrap().term,
            requester: actor.reference(kernel),
            nonce: IntentNonce::from_bytes([nonce; 32]),
            action: changes,
        },
        &actor.device,
    )
    .unwrap()
}

fn domain_request(
    session: &ResourceSession<impl Repository>,
    actor: &Actor,
    change: DomainChange,
    seal: Vec<FactId>,
    nonce: u8,
) -> SignedRequest<DomainProposal> {
    let kernel = session.kernel().unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: authority.current_control().unwrap(),
            term: authority.manager().unwrap().term,
            requester: actor.reference(kernel),
            nonce: IntentNonce::from_bytes([nonce; 32]),
            action: DomainProposal {
                change,
                seal: seal_index(kernel, seal).commitment(),
            },
        },
        &actor.device,
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn new_key_signatures_recheck_identity_cuts_without_rejecting_original_historical_evidence() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for retirement in [false, true] {
        let repository = TestRepository::default();
        let (mut session, manager) = setup_repository(repository.clone(), &[&alice, &bob], 0xf0);
        set_member(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(Role::Viewer),
            vec![],
            1,
        );
        let caller = alice.caller(session.kernel().unwrap());
        session
            .cache_local_private_key(&caller, &manager, &mut Entropy(0x50))
            .unwrap();
        let extra = enrollment(&bob, 0x60);
        let extra_device = extra.enroll[0].subject.device;
        if retirement {
            let record = user_record(&bob, bob.genesis.id(), extra, 1);
            session
                .apply_control(
                    replica_kernel::ControlTransition::ObserveUser(Box::new(record)),
                    &mut Entropy(0x61),
                )
                .unwrap();
        }
        let prepared = session
            .kernel()
            .unwrap()
            .prepare_key_distribution(
                &caller,
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([2; 32]),
                &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                &mut Entropy(0x62),
            )
            .unwrap();
        let request = domain_request(
            &session,
            &alice,
            DomainChange::RotateSecret {
                distribution: Box::new(prepared.distribution().clone()),
            },
            vec![],
            2,
        );
        let historical = ControlRecord::sign(
            request.clone(),
            alice.reference(session.kernel().unwrap()),
            &manager,
        )
        .unwrap();
        let changes = if retirement {
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![extra_device]),
                next_manager: None,
            }
        } else {
            enrollment(&bob, 0x64)
        };
        let record = user_record(
            &bob,
            bob.reference(session.kernel().unwrap()).control,
            changes,
            3,
        );
        session
            .apply_control(
                replica_kernel::ControlTransition::ObserveUser(Box::new(record)),
                &mut Entropy(0x65),
            )
            .unwrap();
        let before = repository.records.borrow().clone();
        let checkpoint = session.kernel().unwrap().control_checkpoint();
        let signer = CountSigner::new(&manager);
        let mut entropy = FailAfter {
            remaining: 0,
            entropy: Entropy(0x66),
        };
        assert_eq!(
            session.issue_domain_control(&caller, request.clone(), &signer, &mut entropy),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(signer.calls.get(), 0);
        assert_eq!(
            session.issue_domain_control_with_stored_key(&caller, request, &mut entropy),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(*repository.records.borrow(), before);
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);

        let id = DomainControlId::from_object_id(historical.object_id());
        session
            .apply_control(
                replica_kernel::ControlTransition::ObserveDomain(Box::new(historical)),
                &mut Entropy(0x68),
            )
            .unwrap();
        session
            .finish_domain(
                DOMAIN,
                id,
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
                &mut Entropy(0x69),
            )
            .unwrap();
        if retirement {
            assert!(matches!(
                session.open_crypto_ready(&caller, DOMAIN),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
        } else {
            assert!(!matches!(
                session.open_crypto_ready(&caller, DOMAIN),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
        }
        let fresh = session
            .kernel()
            .unwrap()
            .prepare_key_distribution(
                &caller,
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([4; 32]),
                &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                &mut Entropy(0x70),
            )
            .unwrap();
        let request = domain_request(
            &session,
            &alice,
            DomainChange::RotateSecret {
                distribution: Box::new(fresh.distribution().clone()),
            },
            vec![],
            4,
        );
        let signed = session
            .issue_domain_control(&caller, request, &signer, &mut Entropy(0x78))
            .unwrap();
        assert_eq!(signer.calls.get(), 1);
        session
            .finish_domain(
                DOMAIN,
                DomainControlId::from_object_id(signed.object_id()),
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
                &mut Entropy(0x79),
            )
            .unwrap();
        session
            .kernel()
            .unwrap()
            .open_key_publication(&caller, DOMAIN)
            .unwrap();
    }
}

fn result_key<A: replica_kernel::ControlAction>(request: &SignedRequest<A>) -> LocalRecordId {
    let mut locator = Encoder::default();
    locator.array(4);
    SchemaVersion.encode(&mut locator);
    request.body.scope.encode(&mut locator);
    locator.unsigned(request.body.term);
    request.body.predecessor.encode(&mut locator);
    store_key().record_id(
        STORE,
        LocalRecordPurpose::ManagementResult,
        &locator.into_bytes(),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_user_requests_survive_restart_without_resigning_or_allocating_a_second_successor() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository(repository.clone(), &[&alice], 0xf0);
    let signer = CountSigner::new(&alice.manager);
    let caller = alice.caller(session.kernel().unwrap());
    let request = user_request(&session, &alice, enrollment(&alice, 90), 1);
    let record = session
        .issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x60))
        .unwrap();
    assert_eq!(record.request, request);
    assert_eq!(signer.calls.get(), 1);
    let before = repository.records.borrow().clone();
    drop(session.into_repository());
    let mut session =
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x90)).unwrap();
    assert!(matches!(
        session.issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x61)),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let caller = alice.caller(session.kernel().unwrap());
    signer.enabled.set(false);
    assert_eq!(
        session.issue_user_control(
            &caller,
            request.clone(),
            &signer,
            &mut FailAfter {
                remaining: 0,
                entropy: Entropy(0x62)
            }
        ),
        Ok(record.clone())
    );
    assert_eq!(signer.calls.get(), 1);
    assert_eq!(*repository.records.borrow(), before);
    let mut changed = request.body.clone();
    changed.nonce = IntentNonce::from_bytes([2; 32]);
    let changed = SignedRequest::sign(changed, &alice.device).unwrap();
    assert_eq!(
        session.issue_user_control(&caller, changed, &signer, &mut Entropy(0x63)),
        Err(IntentError::ManagementConflict)
    );
    signer.enabled.set(true);
    let next = user_request(&session, &alice, enrollment(&alice, 91), 3);
    session
        .issue_user_control(&caller, next, &signer, &mut Entropy(0x64))
        .unwrap();
    signer.enabled.set(false);
    assert_eq!(
        session.issue_user_control(&caller, request, &signer, &mut Entropy(0x65)),
        Ok(record)
    );
    assert_eq!(signer.calls.get(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_issuance_persists_deny_barriers_but_does_not_complete_a_missing_seal_or_grant() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup_ready(&[&alice, &bob]);
    let signer = CountSigner::new(&manager);
    let caller = alice.caller(session.kernel().unwrap());
    let fact = file(session.kernel().unwrap(), &alice, vec![], 0x51);
    let request = domain_request(
        &session,
        &alice,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        vec![fact.id()],
        1,
    );
    let record = session
        .issue_domain_control(&caller, request.clone(), &signer, &mut Entropy(0x60))
        .unwrap();
    let id = DomainControlId::from_object_id(record.object_id());
    let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(authority.status(), ControlStatus::WaitingSeal);
    assert_eq!(
        authority.can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        session.finish_domain(
            DOMAIN,
            id,
            &seal_index(session.kernel().unwrap(), vec![fact.id()]),
            &mut Entropy(0x61)
        ),
        Err(IntentError::Rule(RuleError::MissingFact(fact.id())))
    );
    signer.enabled.set(false);
    assert_eq!(
        session.issue_domain_control(&caller, request.clone(), &signer, &mut Entropy(0x62)),
        Ok(record)
    );
    let mut next = request.body;
    next.predecessor = id;
    next.nonce = IntentNonce::from_bytes([2; 32]);
    let next = SignedRequest::sign(next, &alice.device).unwrap();
    assert!(matches!(
        session.issue_domain_control(&caller, next, &signer, &mut Entropy(0x63)),
        Err(IntentError::Rule(RuleError::WaitingSeal))
    ));
    assert_eq!(signer.calls.get(), 1);
    session
        .retain_history_candidate(fact.original(), &mut Entropy(0x64))
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            id,
            &seal_index(session.kernel().unwrap(), vec![fact.id()]),
            &mut Entropy(0x65),
        )
        .unwrap();
    let reader = session
        .kernel()
        .unwrap()
        .open_read(
            &bob.caller(session.kernel().unwrap()),
            DOMAIN,
            RESOURCE,
            &[],
        )
        .unwrap();
    let request = domain_request(
        &session,
        &alice,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![],
        3,
    );
    signer.enabled.set(true);
    session
        .issue_domain_control(&caller, request, &signer, &mut Entropy(0x66))
        .unwrap();
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
    assert!(matches!(
        session.kernel().unwrap().read_fact(&reader, fact.id()),
        Err(RuleError::StaleGeneration)
    ));
    assert_eq!(signer.calls.get(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn normal_handoffs_stop_old_user_and_domain_signers_before_any_new_output_even_after_restart() {
    let alice = Actor::new(10);
    let (mut session, _) = setup(&[&alice]);
    let next =
        ManagementSigningKey::generate(ControlScope::User(alice.subject.user), &mut Entropy(0x80))
            .unwrap();
    let signer = CountSigner::new(&alice.manager);
    let caller = alice.caller(session.kernel().unwrap());
    let request = user_request(
        &session,
        &alice,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![]),
            next_manager: Some(Appointment::new(1, alice.subject, &next).unwrap()),
        },
        1,
    );
    let handoff = session
        .issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x60))
        .unwrap();
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    signer.enabled.set(false);
    assert_eq!(
        session.issue_user_control(&caller, request, &signer, &mut Entropy(0x61)),
        Ok(handoff)
    );
    let request = user_request(&session, &alice, enrollment(&alice, 91), 2);
    assert_eq!(
        session.issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x62)),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    assert_eq!(signer.calls.get(), 1);
    session
        .issue_user_control(&caller, request, &next, &mut Entropy(0x63))
        .unwrap();

    let (mut session, manager) = setup(&[&alice]);
    let next =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x81)).unwrap();
    let signer = CountSigner::new(&manager);
    let caller = alice.caller(session.kernel().unwrap());
    let request = domain_request(
        &session,
        &alice,
        DomainChange::Handoff {
            manager: Appointment::new(1, alice.subject, &next).unwrap(),
            host: alice.reference(session.kernel().unwrap()),
        },
        vec![],
        1,
    );
    let handoff = session
        .issue_domain_control(&caller, request.clone(), &signer, &mut Entropy(0x60))
        .unwrap();
    let id = DomainControlId::from_object_id(handoff.object_id());
    session
        .finish_domain(
            DOMAIN,
            id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x61),
        )
        .unwrap();
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x91),
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    signer.enabled.set(false);
    assert_eq!(
        session.issue_domain_control(&caller, request, &signer, &mut Entropy(0x62)),
        Ok(handoff)
    );
    let request = domain_request(
        &session,
        &alice,
        DomainChange::SetMember {
            user: UserId::from_bytes([0x82; 32]),
            role: Some(Role::Viewer),
        },
        vec![],
        2,
    );
    assert_eq!(
        session.issue_domain_control(&caller, request.clone(), &signer, &mut Entropy(0x63)),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    assert_eq!(signer.calls.get(), 1);
    session
        .issue_domain_control(&caller, request, &next, &mut Entropy(0x64))
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_issuance_preserves_the_original_signed_result_and_never_signs_again_during_recovery() {
    let alice = Actor::new(10);
    for mode in 0..5 {
        let fault = Rc::new(Cell::new(None));
        let (mut session, _) = setup_repository(
            FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            },
            &[&alice],
            0xf0,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let signer = CountSigner::new(&alice.manager);
        let request = user_request(&session, &alice, enrollment(&alice, 90), 1);
        let expected = ControlRecord::sign(
            request.clone(),
            alice.reference(session.kernel().unwrap()),
            &alice.manager,
        )
        .unwrap();
        let failed = if mode < 2 {
            fault.set(Some(if mode == 0 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            session.issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x60))
        } else {
            session.issue_user_control(
                &caller,
                request.clone(),
                &signer,
                &mut FailAfter {
                    remaining: mode - 2,
                    entropy: Entropy(0x60),
                },
            )
        };
        assert!(failed.is_err());
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        signer.enabled.set(false);
        assert!(matches!(
            session.issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x61)),
            Err(IntentError::RecoveryRequired)
        ));
        session.recover(&mut Entropy(0x90)).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(
            session.issue_user_control(&caller, request, &signer, &mut Entropy(0x62)),
            Ok(expected)
        );
        assert_eq!(signer.calls.get(), 1);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_management_result_cannot_disappear_or_drift_away_from_its_committed_control_evidence() {
    let alice = Actor::new(10);
    for corrupt in [false, true] {
        let repository = TestRepository::default();
        let (mut session, _) = setup_repository(repository.clone(), &[&alice], 0xf0);
        let caller = alice.caller(session.kernel().unwrap());
        let request = user_request(&session, &alice, enrollment(&alice, 90), 1);
        let key = result_key(&request);
        session
            .issue_user_control(&caller, request, &alice.manager, &mut Entropy(0x60))
            .unwrap();
        drop(session.into_repository());
        if corrupt {
            repository
                .records
                .borrow_mut()
                .get_mut(&key)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        } else {
            repository.records.borrow_mut().remove(&key).unwrap();
        }
        assert!(matches!(
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)),
            Err(IntentError::InvalidSessionState)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn stored_results_never_override_later_retirement_recovery_or_external_fork_evidence() {
    use replica_kernel::ControlTransition;
    use replica_kernel::identity::UserRecovery;
    let alice = Actor::new(10);
    for mode in 0..3 {
        let (mut session, _) = setup(&[&alice]);
        let caller = alice.caller(session.kernel().unwrap());
        let signer = CountSigner::new(&alice.manager);
        let request = user_request(&session, &alice, enrollment(&alice, 90), 1);
        let record = session
            .issue_user_control(&caller, request.clone(), &signer, &mut Entropy(0x60))
            .unwrap();
        let next = ManagementSigningKey::generate(
            ControlScope::User(alice.subject.user),
            &mut Entropy(0x80),
        )
        .unwrap();
        match mode {
            0 => {
                let device = DeviceSigningKey::generate(&mut Entropy(90)).unwrap();
                let retirement = user_request(
                    &session,
                    &alice,
                    DeviceChanges {
                        enroll: vec![],
                        retire: CanonicalSet::new(vec![alice.subject.device]),
                        next_manager: Some(
                            Appointment::new(
                                1,
                                replica_kernel::Subject {
                                    user: alice.subject.user,
                                    device: protocol_crypto::DeviceSigner::device_id(&device),
                                },
                                &next,
                            )
                            .unwrap(),
                        ),
                    },
                    2,
                );
                session
                    .issue_user_control(&caller, retirement, &signer, &mut Entropy(0x61))
                    .unwrap();
            }
            1 => {
                let id = UserControlId::from_object_id(record.object_id());
                let recovery = UserRecovery::sign(
                    CanonicalSet::new(vec![id]),
                    id,
                    DeviceChanges {
                        enroll: vec![],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: Some(Appointment::new(9, alice.subject, &next).unwrap()),
                    },
                    IntentNonce::from_bytes([2; 32]),
                    &alice.root,
                )
                .unwrap();
                session
                    .apply_control(
                        ControlTransition::RecoverUser(Box::new(recovery)),
                        &mut Entropy(0x61),
                    )
                    .unwrap();
            }
            _ => {
                let mut other = request.body.clone();
                other.action = enrollment(&alice, 91);
                other.nonce = IntentNonce::from_bytes([2; 32]);
                let other = ControlRecord::sign(
                    SignedRequest::sign(other, &alice.device).unwrap(),
                    record.host,
                    &alice.manager,
                )
                .unwrap();
                // A local retry slot must not hide real remote equivocation.
                session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(other)),
                        &mut Entropy(0x61),
                    )
                    .unwrap();
                assert_eq!(
                    session
                        .kernel()
                        .unwrap()
                        .identity(alice.subject.user)
                        .unwrap()
                        .status(),
                    ControlStatus::Fork
                );
            }
        }
        let calls = signer.calls.get();
        signer.enabled.set(false);
        let result = session.issue_user_control(&caller, request, &signer, &mut Entropy(0x62));
        if mode == 1 {
            assert_eq!(result, Ok(record));
            let fresh = user_request(&session, &alice, enrollment(&alice, 91), 3);
            assert_eq!(
                session.issue_user_control(&caller, fresh, &signer, &mut Entropy(0x63)),
                Err(IntentError::Rule(RuleError::NotAuthorized))
            );
        } else {
            assert!(matches!(
                result,
                Err(IntentError::Rule(
                    RuleError::DeviceRetired | RuleError::ControlFork
                ))
            ));
        }
        assert_eq!(signer.calls.get(), calls);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn current_caller_scope_host_term_and_frontier_are_checked_before_invoking_the_signer() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup(&[&alice, &bob]);
    set_member(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let other = bob.caller(session.kernel().unwrap());
    let signer = CountSigner::new(&manager);
    signer.enabled.set(false);
    let request = domain_request(
        &session,
        &alice,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        vec![],
        2,
    );
    assert_eq!(
        session.issue_domain_control(&other, request.clone(), &signer, &mut Entropy(0x60)),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    for mode in 0..3 {
        let mut changed = request.body.clone();
        match mode {
            0 => changed.term += 1,
            1 => {
                changed.predecessor =
                    DomainControlId::from_object_id(ObjectId::from_bytes([99; 32]))
            }
            _ => changed.scope = ControlScope::User(alice.subject.user),
        }
        let changed = SignedRequest::sign(changed, &alice.device).unwrap();
        assert!(matches!(
            session.issue_domain_control(&caller, changed, &signer, &mut Entropy(0x61)),
            Err(IntentError::Rule(
                RuleError::WrongScope | RuleError::WrongTerm | RuleError::StaleGeneration
            ))
        ));
    }
    let same_key_wrong_scope =
        ManagementSigningKey::generate(ControlScope::User(alice.subject.user), &mut Entropy(0xe0))
            .unwrap();
    assert_eq!(same_key_wrong_scope.public_key(), manager.public_key());
    let wrong = CountSigner::new(&same_key_wrong_scope);
    wrong.enabled.set(false);
    assert_eq!(
        session.issue_domain_control(&caller, request.clone(), &wrong, &mut Entropy(0x62)),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    assert_eq!(wrong.calls.get(), 0);
    let mut invalid = request.clone();
    invalid.signature = Ed25519Signature::from_bytes([0; 64]);
    assert_eq!(
        session.issue_domain_control(&caller, invalid, &signer, &mut Entropy(0x62)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::InvalidSignature
        )))
    );
    let mut invalid = request.body.clone();
    invalid.action.change = DomainChange::SetMember {
        user: bob.subject.user,
        role: Some(Role::Owner),
    };
    let invalid = SignedRequest::sign(invalid, &alice.device).unwrap();
    assert_eq!(
        session.issue_domain_control(&caller, invalid, &signer, &mut Entropy(0x62)),
        Err(IntentError::Rule(RuleError::InvalidChange))
    );
    let mut invalid = request.body.clone();
    invalid.requester = bob.reference(session.kernel().unwrap());
    let invalid = SignedRequest::sign(invalid, &bob.device).unwrap();
    assert_eq!(
        session.issue_domain_control(&caller, invalid, &signer, &mut Entropy(0x62)),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    let user_signer = CountSigner::new(&alice.manager);
    user_signer.enabled.set(false);
    for invalid_registration in [false, true] {
        let mut changes = if invalid_registration {
            enrollment(&alice, 90)
        } else {
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            }
        };
        if invalid_registration {
            changes.enroll[0].signature = Ed25519Signature::from_bytes([0; 64]);
        }
        let invalid = user_request(&session, &alice, changes, 3);
        assert!(matches!(
            session.issue_user_control(&caller, invalid, &user_signer, &mut Entropy(0x62)),
            Err(IntentError::Rule(
                RuleError::InvalidChange | RuleError::Crypto(CryptoError::InvalidSignature)
            ))
        ));
    }
    assert_eq!(user_signer.calls.get(), 0);
    session.lock().unwrap();
    assert_eq!(
        session.issue_domain_control(&caller, request.clone(), &signer, &mut Entropy(0x63)),
        Err(IntentError::Rule(RuleError::Locked))
    );
    session.unlock(alice.subject, &alice.device).unwrap();
    assert_eq!(
        session.issue_domain_control(&caller, request, &signer, &mut Entropy(0x64)),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(signer.calls.get(), 0);
}
