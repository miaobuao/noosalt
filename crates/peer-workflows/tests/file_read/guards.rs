use super::*;
use std::cell::Cell;
use std::rc::Rc;

use protocol_crypto::{DeviceSigner, DeviceSigningKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::{EndpointId, LocalStoreId};
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::{Appointment, ControlTransition, Subject};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn host_reopen_never_revives_a_plaintext_stream_or_its_old_caller() {
    use peer_workflows::{HostError, HostLockState, ResourceHost};

    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let body = body(&[b"first", b"second"], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let fact = retain(&mut session, &alice, vec![], body.content, &mut entropy);
    let caller = alice.caller(session.kernel().unwrap());
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[],
            },
            &key,
            0..11,
        )
        .unwrap();
    assert!(matches!(
        session.read_file_range(&objects, &caller, &mut stream),
        Ok(FileReadStep::Progress(_))
    ));
    let first = session
        .read_file_range(&objects, &caller, &mut stream)
        .unwrap();
    assert!(matches!(&first, FileReadStep::Fragment(fragment) if fragment.as_bytes() == b"first"));
    let reads = objects.reads.get();
    let mut host = ResourceHost::from_session(session);
    assert_eq!(host.lock(), Ok(HostLockState::Locked));
    assert!(matches!(host.session(), Err(HostError::Locked)));
    let attempt = host.begin_unlock(alice.subject).unwrap();
    let current = host
        .complete_unlock(attempt, store_key(), &alice.device, &mut entropy)
        .unwrap();
    let session = host.session_mut().unwrap();
    for caller in [&caller, &current] {
        assert!(matches!(
            session.read_file_range(&objects, caller, &mut stream),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
    }
    assert_eq!(objects.reads.get(), reads);
    // Already delivered bytes and externally owned streams are not erased by
    // dropping this host's session. They still cannot authorize new output.
    assert!(matches!(&first, FileReadStep::Fragment(fragment) if fragment.as_bytes() == b"first"));
    drop(stream);
    let mut fresh = session
        .open_file_range(
            &mut objects,
            &current,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[],
            },
            &key,
            5..11,
        )
        .unwrap();
    assert_eq!(drain(session, &objects, &current, &mut fresh).0, b"second");
    session
        .finish_file_range(&objects, &current, fresh)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn incomplete_finish_cancellation_drop_cleanup_and_recovery_release_only_runtime_protection() {
    let alice = Actor::new(10);
    for cleanup in 0..4 {
        let (mut session, _) = setup_ready(&[&alice]);
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let body = body(&[b"leased"], &mut entropy);
        cache(&mut session, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut session,
            &alice,
            vec![],
            body.content.clone(),
            &mut entropy,
        );
        let caller = alice.caller(session.kernel().unwrap());
        let all = selected(&body);
        let stale = session.retention().unwrap().evaluate(&all).unwrap();
        let stream = session
            .open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                0..1,
            )
            .unwrap();
        let second = session
            .open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                1..2,
            )
            .unwrap();
        assert!(matches!(
            session.begin_collection(stale, &mut entropy),
            Err(IntentError::Retention(RetentionError::StalePlan))
        ));
        session.cancel_file_range(second).unwrap();
        assert_eq!(
            session
                .retention()
                .unwrap()
                .evaluate(&all)
                .unwrap()
                .objects()
                .len(),
            0
        );
        match cleanup {
            0 => session.cancel_file_range(stream).unwrap(),
            1 => assert_eq!(
                session.finish_file_range(&objects, &caller, stream),
                Err(IntentError::Object(ObjectError::IncompleteRead))
            ),
            _ => {
                drop(stream);
                assert_eq!(
                    session
                        .retention()
                        .unwrap()
                        .evaluate(&all)
                        .unwrap()
                        .objects()
                        .len(),
                    0
                );
                if cleanup == 2 {
                    assert_eq!(session.plan_collection(&all).unwrap().objects().len(), 2);
                } else {
                    session.recover(&mut entropy).unwrap();
                }
            }
        }
        let plan = session.retention().unwrap().evaluate(&all).unwrap();
        assert_eq!(plan.objects().len(), 2);
        session.begin_collection(plan, &mut entropy).unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        assert_eq!(
            session.retention().unwrap().object_state(body.root.id()),
            ObjectState::Deleting
        );
        assert!(matches!(
            session.open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[]
                },
                &key,
                0..1
            ),
            Err(IntentError::Retention(RetentionError::ObjectDeleting(_)))
        ));
        assert_eq!(objects.reads.get(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_subject_namespace_lock_recovery_removal_and_retirement_stop_even_empty_or_completed_reads()
{
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for change in 0..4 {
        let (mut session, manager) = setup_ready(&[&alice, &bob]);
        set_member_ready(
            &mut session,
            &alice,
            &manager,
            bob.subject.user,
            Some(Role::Viewer),
            vec![],
            1,
        );
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let body = body(&[b"qualifications"], &mut entropy);
        cache(&mut session, &mut objects, &body, &mut entropy);
        let fact = retain(&mut session, &alice, vec![], body.content, &mut entropy);
        let caller = bob.caller(session.kernel().unwrap());
        let mut stream = session
            .open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                1..2,
            )
            .unwrap();
        let mut empty = session
            .open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                0..0,
            )
            .unwrap();
        let other = alice.caller(session.kernel().unwrap());
        assert!(matches!(
            session.read_file_range(&objects, &other, &mut stream),
            Err(IntentError::Rule(RuleError::WrongSubject))
        ));
        objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
        for stream in [&mut stream, &mut empty] {
            assert!(matches!(
                session.read_file_range(&objects, &caller, stream),
                Err(IntentError::InvalidStore)
            ));
        }
        objects.inner.namespace = None;
        assert_eq!(objects.reads.get(), 0);
        assert!(matches!(
            session.read_file_range(&objects, &caller, &mut stream),
            Ok(FileReadStep::Progress(_))
        ));
        if change >= 2 {
            assert_eq!(drain(&session, &objects, &caller, &mut stream).0, b"u");
        }
        let reads = objects.reads.get();
        match change {
            0 => session.lock().unwrap(),
            1 => session.recover(&mut entropy).unwrap(),
            2 => set_member(
                &mut session,
                &alice,
                &manager,
                bob.subject.user,
                None,
                vec![fact.id()],
                2,
            ),
            _ => {
                let next = DeviceSigningKey::generate(&mut entropy).unwrap();
                let next_subject = Subject {
                    user: bob.subject.user,
                    device: next.device_id(),
                };
                let manager = ManagementSigningKey::generate(
                    ControlScope::User(bob.subject.user),
                    &mut entropy,
                )
                .unwrap();
                let retirement = user_record(
                    &bob,
                    bob.genesis.id(),
                    DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                bob.subject.user,
                                EndpointId::from_bytes([0x94; 32]),
                                [0x95; 32],
                                &next,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![bob.subject.device]),
                        next_manager: Some(Appointment::new(1, next_subject, &manager).unwrap()),
                    },
                    3,
                );
                session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(retirement)),
                        &mut entropy,
                    )
                    .unwrap();
            }
        }
        for stream in [&mut stream, &mut empty] {
            assert!(matches!(
                session.read_file_range(&objects, &caller, stream),
                Err(IntentError::Rule(
                    RuleError::Locked | RuleError::StaleGeneration | RuleError::DeviceRetired
                ))
            ));
        }
        for stream in [stream, empty] {
            assert!(matches!(
                session.finish_file_range(&objects, &caller, stream),
                Err(IntentError::Rule(
                    RuleError::Locked | RuleError::StaleGeneration | RuleError::DeviceRetired
                ))
            ));
        }
        assert_eq!(objects.reads.get(), reads);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn failed_open_and_wrong_key_contexts_never_leave_an_unowned_lease_or_expose_content() {
    let alice = Actor::new(10);
    let (mut session, _) = setup_ready(&[&alice]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let body = body(&[b"private"], &mut entropy);
    let fact = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let caller = alice.caller(session.kernel().unwrap());
    assert!(
        matches!(session.open_file_range(&mut objects, &caller, replica_kernel::FileReadRequest { target: target(), version: fact.id(), proofs: &[] }, &key, 0..1), Err(IntentError::Retention(RetentionError::MissingObject(id))) if id == body.root.id())
    );
    cache(&mut session, &mut objects, &body, &mut entropy);
    objects.inner.fault.set(Some(Fault::RecoveryBarrier));
    assert!(matches!(
        session.open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[]
            },
            &key,
            0..1
        ),
        Err(IntentError::Repository(RepositoryError::Unavailable))
    ));
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&selected(&body))
            .unwrap()
            .objects()
            .len(),
        2
    );
    let recoveries = objects.recoveries;
    for range in [Range { start: 2, end: 1 }, 0..8, u64::MAX..u64::MAX] {
        assert!(matches!(
            session.open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[]
                },
                &key,
                range
            ),
            Err(IntentError::Object(ObjectError::InvalidRange))
        ));
    }
    let foreign = DomainIndexKey::from_bytes(
        protocol_types::AccessDomainId::from_bytes([0xff; 32]),
        [2; 32],
    );
    assert!(matches!(
        session.open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[]
            },
            &foreign,
            0..1
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            protocol_crypto::CryptoError::DomainMismatch
        )))
    ));
    objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
    assert!(matches!(
        session.open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fact.id(),
                proofs: &[]
            },
            &key,
            0..1
        ),
        Err(IntentError::InvalidStore)
    ));
    objects.inner.namespace = None;
    assert_eq!(objects.recoveries, recoveries);
    let wrong = DomainIndexKey::from_bytes(DOMAIN, [3; 32]);
    let reads = objects.reads.get();
    for range in [0..0, 0..1] {
        assert!(matches!(
            session.open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[]
                },
                &wrong,
                range
            ),
            Err(IntentError::Rule(RuleError::Crypto(
                protocol_crypto::CryptoError::IndexCommitmentMismatch
            )))
        ));
    }
    assert_eq!(objects.reads.get(), reads);
    assert_eq!(objects.recoveries, recoveries);
    assert_eq!(
        session
            .retention()
            .unwrap()
            .evaluate(&selected(&body))
            .unwrap()
            .objects()
            .len(),
        2
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unsealed_closed_phase_metadata_cannot_open_body_reads_or_acquire_a_version_lease() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup_ready(&[&alice, &bob]);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x60);
    let key = index();
    let body = body(&[b"confirmed"], &mut entropy);
    cache(&mut session, &mut objects, &body, &mut entropy);
    let first = retain(
        &mut session,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let unsealed = retain(
        &mut session,
        &alice,
        vec![first.id()],
        body.content,
        &mut entropy,
    );
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![first.id()],
        1,
    );
    let caller = bob.caller(session.kernel().unwrap());
    let recoveries = objects.recoveries;
    assert!(matches!(
        session.open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[]
            },
            &key,
            0..1
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!(objects.recoveries, recoveries);
    assert_eq!(objects.reads.get(), 0);
    grant_history(&mut session, &alice, &manager, &bob, first.body().policy);
    assert!(matches!(
        session.open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: unsealed.id(),
                proofs: &[]
            },
            &key,
            0..1
        ),
        Err(IntentError::Rule(RuleError::ClosedPhase))
    ));
    assert_eq!(objects.recoveries, recoveries);
    assert_eq!(objects.reads.get(), 0);
    let mut stream = session
        .open_file_range(
            &mut objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[],
            },
            &key,
            0..1,
        )
        .unwrap();
    assert_eq!(drain(&session, &objects, &caller, &mut stream).0, b"c");
    session
        .finish_file_range(&objects, &caller, stream)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_narrowing_closes_reads_and_recovery_never_revives_old_streams() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for committed in [false, true] {
        let fault = Rc::new(Cell::new(None));
        let (mut session, manager) = setup_repository_ready(
            FaultRepository {
                inner: TestRepository::default(),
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
            Some(Role::Viewer),
            vec![],
            1,
        );
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x60);
        let key = index();
        let body = body(&[b"barrier"], &mut entropy);
        cache(&mut session, &mut objects, &body, &mut entropy);
        let fact = retain(&mut session, &alice, vec![], body.content, &mut entropy);
        let caller = bob.caller(session.kernel().unwrap());
        let mut stream = session
            .open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                0..1,
            )
            .unwrap();
        assert!(matches!(
            session.read_file_range(&objects, &caller, &mut stream),
            Ok(FileReadStep::Progress(_))
        ));
        let narrowing = domain_record(
            session.kernel().unwrap(),
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: None,
            },
            vec![fact.id()],
            2,
        );
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert!(
            session
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(narrowing)),
                    &mut entropy
                )
                .is_err()
        );
        let reads = objects.reads.get();
        assert!(matches!(
            session.read_file_range(&objects, &caller, &mut stream),
            Err(IntentError::RecoveryRequired)
        ));
        session.recover(&mut entropy).unwrap();
        let caller = bob.caller(session.kernel().unwrap());
        assert!(matches!(
            session.read_file_range(&objects, &caller, &mut stream),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
        assert_eq!(objects.reads.get(), reads);
        assert_eq!(
            session.finish_file_range(&objects, &caller, stream),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert!(matches!(
            session.open_file_range(
                &mut objects,
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[]
                },
                &key,
                0..1
            ),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        ));
    }
}
