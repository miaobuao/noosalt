use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::FileWriteIntent;
use peer_workflows::{ControlEvidence, ControlEvidenceKey, IntentError, ResourceSession};
use protocol_crypto::{CryptoError, DeviceSigner, DeviceSigningKey, ManagementSigningKey};
use protocol_types::codec::{Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::local::{LocalRecordBinding, LocalRecordPurpose};
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainRecovery, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use replica_kernel::repository::RepositoryError;
use replica_kernel::{
    Appointment, ControlCheckpoint, ControlStatus, ControlTransition, RuleError, Subject,
};

use crate::support;
use support::*;

fn reopen<R: replica_kernel::repository::Repository>(
    session: ResourceSession<R>,
    seed: u8,
) -> ResourceSession<R> {
    ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(seed),
    )
    .unwrap()
}

fn apply_domain(
    session: &mut ResourceSession<impl replica_kernel::repository::Repository>,
    record: replica_kernel::ControlRecord<replica_kernel::authority::DomainProposal>,
    seal: Vec<FactId>,
    entropy: &mut Entropy,
) {
    let evidence = seal_index(session.kernel().unwrap(), seal);
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(ControlTransition::ObserveDomain(Box::new(record)), entropy)
        .unwrap();
    session
        .finish_domain(DOMAIN, id, &evidence, entropy)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_controls_restore_deny_barriers_without_finishing_missing_seals_or_granting_access() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup(&[&alice, &bob]);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let kernel = session.kernel().unwrap();
    let caller = bob.caller(kernel);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let missing = FactId::from_object_id(ObjectId::from_bytes([0x91; 32]));
    let record = domain_record(
        kernel,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![missing],
        2,
    );
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record.clone())),
            &mut Entropy(0x70),
        )
        .unwrap();
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let mut session = reopen(session, 0x80);
    let kernel = session.kernel().unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().status(),
        ControlStatus::WaitingSeal
    );
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .can_edit(alice.subject.user),
        Err(RuleError::WaitingSeal)
    );
    assert!(matches!(
        kernel.read_fact(&reader, missing),
        Err(RuleError::StaleGeneration)
    ));
    assert_eq!(
        session.finish_domain(
            DOMAIN,
            id,
            &seal_index(session.kernel().unwrap(), vec![missing]),
            &mut Entropy(0x81)
        ),
        Err(IntentError::Rule(RuleError::MissingFact(missing)))
    );
    // Reobserving the same signed record does not create another generation.
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x82),
        )
        .unwrap();
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);

    let (mut grant, manager) = setup(&[&alice, &bob]);
    let record = domain_record(
        grant.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        vec![missing],
        3,
    );
    grant
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x70),
        )
        .unwrap();
    let grant = reopen(grant, 0x90);
    assert_eq!(
        grant
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn seal_validation_closure_replays_before_retirement_without_restoring_the_historical_author() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup(&[&alice, &bob]);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let first = file(session.kernel().unwrap(), &bob, vec![], 1);
    let second = file(session.kernel().unwrap(), &bob, vec![first.id()], 2);
    session
        .retain_history_candidate(first.original(), &mut Entropy(0x50))
        .unwrap();
    session
        .retain_history_candidate(second.original(), &mut Entropy(0x50))
        .unwrap();
    let removal = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![first.id(), second.id()],
        2,
    );
    apply_domain(
        &mut session,
        removal,
        vec![first.id(), second.id()],
        &mut Entropy(0x70),
    );
    let device = DeviceSigningKey::generate(&mut Entropy(0x71)).unwrap();
    let manager =
        ManagementSigningKey::generate(ControlScope::User(bob.subject.user), &mut Entropy(0x72))
            .unwrap();
    let subject = Subject {
        user: bob.subject.user,
        device: device.device_id(),
    };
    let retire = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    subject.user,
                    EndpointId::from_bytes([0x73; 32]),
                    [0x74; 32],
                    &device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![bob.subject.device]),
            next_manager: Some(Appointment::new(1, subject, &manager).unwrap()),
        },
        3,
    );
    let original = ControlEvidence::UserControl(Box::new(retire.clone()));
    let original_key = ControlEvidenceKey::User(
        bob.subject.user,
        UserControlId::from_object_id(retire.object_id()),
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retire)),
            &mut Entropy(0x75),
        )
        .unwrap();
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let session = reopen(session, 0x90);
    assert_eq!(
        session.local_control_evidence(original_key),
        Ok(Some(original))
    );
    let kernel = session.kernel().unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert!(matches!(
        kernel.authenticate(bob.subject, &bob.device),
        Err(RuleError::DeviceRetired)
    ));
    let caller = kernel.authenticate(subject, &device).unwrap();
    assert!(matches!(
        kernel.open_read(&caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    let caller = alice.caller(kernel);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [first.id(), second.id()]
    );
    assert_eq!(kernel.read_fact(&reader, second.id()).unwrap(), &second);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retired_management_hosts_remain_suspended_until_signed_recovery_and_old_envelopes_stay_closed() {
    let alice = Actor::new(10);
    let (mut session, domain_manager) = setup(&[&alice]);
    let mut entropy = Entropy(0x60);
    let kernel = session.kernel().unwrap();
    let caller = alice.caller(kernel);
    let distribution = kernel
        .prepare_key_distribution(
            &caller,
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([1; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut entropy,
        )
        .unwrap();
    let record = domain_record(
        kernel,
        &alice,
        &domain_manager,
        DomainChange::RotateSecret {
            distribution: Box::new(distribution.distribution().clone()),
        },
        vec![],
        2,
    );
    apply_domain(&mut session, record, vec![], &mut entropy);
    let publication = session
        .kernel()
        .unwrap()
        .open_key_publication(&caller, DOMAIN)
        .unwrap();
    let expected = distribution.distribution().clone();
    drop(distribution);
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let mut session = reopen(session, 0x90);
    let kernel = session.kernel().unwrap();
    let caller = alice.caller(kernel);
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert!(
        kernel
            .open_current_phase_secret(&caller, DOMAIN, &alice.receiving)
            .unwrap()
            .verify_commitment(&expected.context(), expected.commitment)
    );
    assert!(matches!(
        kernel.key_envelope(&publication, alice.subject),
        Err(RuleError::StaleGeneration)
    ));
    let reopened = kernel.open_key_publication(&caller, DOMAIN).unwrap();
    let expected_shard = expected.inline_shard().unwrap();
    assert_eq!(
        kernel.key_envelope(&reopened, alice.subject).unwrap(),
        &expected_shard.envelopes[0]
    );
    assert_eq!(
        kernel.index_key_envelope(&reopened, alice.subject).unwrap(),
        &expected_shard.index_envelopes[0]
    );

    let device = DeviceSigningKey::generate(&mut entropy).unwrap();
    let subject = Subject {
        user: alice.subject.user,
        device: device.device_id(),
    };
    let manager =
        ManagementSigningKey::generate(ControlScope::User(subject.user), &mut entropy).unwrap();
    let recovery = UserRecovery::sign(
        kernel.identity(subject.user).unwrap().heads(),
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    subject.user,
                    EndpointId::from_bytes([0x71; 32]),
                    [0x72; 32],
                    &device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![alice.subject.device]),
            next_manager: Some(Appointment::new(1, subject, &manager).unwrap()),
        },
        IntentNonce::from_bytes([3; 32]),
        &alice.root,
    )
    .unwrap();
    let user_original = ControlEvidence::UserRecovery(Box::new(recovery.clone()));
    let user_key = ControlEvidenceKey::User(subject.user, recovery.id());
    session
        .apply_control(
            ControlTransition::RecoverUser(Box::new(recovery)),
            &mut entropy,
        )
        .unwrap();
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let mut session = reopen(session, 0xa0);
    assert_eq!(
        session.local_control_evidence(user_key),
        Ok(Some(user_original))
    );
    let kernel = session.kernel().unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().manager(),
        Err(RuleError::ManagementHostUnavailable)
    );
    let caller = kernel.authenticate(subject, &device).unwrap();
    assert!(matches!(
        kernel.open_current_phase_secret(&caller, DOMAIN, &alice.receiving),
        Err(RuleError::ManagementHostUnavailable)
    ));
    assert!(kernel.key_envelope(&reopened, subject).is_err());
    assert!(matches!(
        kernel.open_key_publication(&caller, DOMAIN),
        Err(RuleError::ManagementHostUnavailable)
    ));
    let authority = kernel.authority(DOMAIN).unwrap();
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: subject.user,
            parents: authority.heads(),
            selected: authority.current_control().unwrap(),
            manager: Appointment::new(1, subject, &manager).unwrap(),
            host: kernel
                .identity(subject.user)
                .unwrap()
                .current_device(subject.device)
                .unwrap()
                .reference(),
            nonce: IntentNonce::from_bytes([4; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    let domain_original = ControlEvidence::DomainRecovery(Box::new(recovery.clone()));
    let domain_key = ControlEvidenceKey::Domain(DOMAIN, recovery.id());
    session
        .apply_control(
            ControlTransition::RecoverDomain(Box::new(recovery)),
            &mut entropy,
        )
        .unwrap();
    let session = reopen(session, 0xb0);
    assert_eq!(
        session.local_control_evidence(domain_key),
        Ok(Some(domain_original))
    );
    let kernel = session.kernel().unwrap();
    let caller = kernel.authenticate(subject, &device).unwrap();
    assert!(kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).is_ok());
    assert!(matches!(
        kernel.open_current_phase_secret(&caller, DOMAIN, &alice.receiving),
        Err(RuleError::WaitingKeys)
    ));
    assert!(matches!(
        kernel.open_key_publication(&caller, DOMAIN),
        Err(RuleError::WaitingKeys)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn control_and_recovery_forks_survive_restarts_without_an_arrival_winner() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup(&[&alice, &bob]);
    let kernel = session.kernel().unwrap();
    let left = domain_record(
        kernel,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    let right = domain_record(
        kernel,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        vec![],
        2,
    );
    let selected = DomainControlId::from_object_id(left.object_id());
    let originals = [left.clone(), right.clone()];
    let mut entropy = Entropy(0x60);
    apply_domain(&mut session, left, vec![], &mut entropy);
    apply_domain(&mut session, right, vec![], &mut entropy);
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let mut session = reopen(session, 0x90);
    for original in &originals {
        let key = ControlEvidenceKey::Domain(
            DOMAIN,
            DomainControlId::from_object_id(original.object_id()),
        );
        assert_eq!(
            session.local_control_evidence(key),
            Ok(Some(ControlEvidence::DomainControl(Box::new(
                original.clone()
            ))))
        );
    }
    let kernel = session.kernel().unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().status(),
        ControlStatus::Fork
    );
    let mut recoveries = Vec::new();
    for nonce in [3, 4] {
        let manager =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
        recoveries.push(
            DomainRecovery::sign(
                DomainRecovery {
                    domain: DOMAIN,
                    owner: alice.subject.user,
                    parents: kernel.authority(DOMAIN).unwrap().heads(),
                    selected,
                    manager: Appointment::new(1, alice.subject, &manager).unwrap(),
                    host: alice.reference(kernel),
                    nonce: IntentNonce::from_bytes([nonce; 32]),
                    signature: Ed25519Signature::from_bytes([0; 64]),
                },
                &alice.root,
            )
            .unwrap(),
        );
    }
    session
        .apply_control(
            ControlTransition::RecoverDomain(Box::new(recoveries[0].clone())),
            &mut entropy,
        )
        .unwrap();
    let mut session = reopen(session, 0xa0);
    let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(
        authority.can_edit(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(authority.can_read(bob.subject.user), Ok(()));
    session
        .apply_control(
            ControlTransition::RecoverDomain(Box::new(recoveries[1].clone())),
            &mut entropy,
        )
        .unwrap();
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let session = reopen(session, 0xb0);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .status(),
        ControlStatus::Fork
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_control_commits_block_all_services_and_recovery_never_forgets_an_observed_narrowing() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for committed in [false, true] {
        let fault = Rc::new(Cell::new(None));
        let repository = TestRepository::default();
        let (mut session, manager) = setup_repository(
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
        let caller = bob.caller(session.kernel().unwrap());
        let old_reader = session
            .kernel()
            .unwrap()
            .open_read(&caller, DOMAIN, RESOURCE, &[])
            .unwrap();
        let operation = OperationId::from_bytes([0x81; 32]);
        let mut service = service();
        let mut entropy = Entropy(0x60);
        service
            .submit(
                &mut session,
                &caller,
                operation,
                FileWriteIntent::Create {
                    target: target(),
                    profile: PROFILE,
                    write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
                    content: content(ObjectId::from_bytes([0x82; 32]), 0),
                },
                &mut entropy,
            )
            .unwrap();
        service
            .prepare(&mut session, &caller, operation, &mut entropy)
            .unwrap();
        let old_admission = service
            .prepare_admission(&mut session, &caller, operation, &bob.device, &mut entropy)
            .unwrap();
        let removal = domain_record(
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
        let before = repository.records.borrow().len();
        let evidence_key = ControlEvidenceKey::Domain(
            DOMAIN,
            DomainControlId::from_object_id(removal.object_id()),
        );
        let original = ControlEvidence::DomainControl(Box::new(removal.clone()));
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert_eq!(
            session.apply_control(
                ControlTransition::ObserveDomain(Box::new(removal.clone())),
                &mut entropy
            ),
            Err(IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            }))
        );
        assert_eq!(
            repository.records.borrow().len(),
            before + usize::from(committed)
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        for key in [
            evidence_key,
            ControlEvidenceKey::User(alice.subject.user, alice.genesis.id()),
        ] {
            assert_eq!(
                session.local_control_evidence(key),
                Err(IntentError::RecoveryRequired)
            );
        }
        assert_eq!(
            service.observe(&session, &caller, operation),
            Err(IntentError::RecoveryRequired)
        );
        fault.set(Some(Fault::RecoveryBarrier));
        assert_eq!(
            session.recover(&mut entropy),
            Err(IntentError::Repository(RepositoryError::Unavailable))
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        session.recover(&mut entropy).unwrap();
        assert_eq!(
            session.local_control_evidence(evidence_key),
            Ok(Some(original.clone()))
        );
        assert_eq!(repository.records.borrow().len(), before + 1);
        assert_eq!(
            session.commit_admission(old_admission, &mut Entropy(0x51)),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert!(matches!(
            session.kernel().unwrap().file_history(&old_reader),
            Err(RuleError::StaleGeneration)
        ));
        let checkpoint = session.kernel().unwrap().control_checkpoint();
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(removal)),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
        let session = reopen(session, 0xb0);
        assert_eq!(
            session.local_control_evidence(evidence_key),
            Ok(Some(original))
        );
        let caller = bob.caller(session.kernel().unwrap());
        assert_eq!(
            service.observe(&session, &caller, operation),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn encryption_preparation_failure_keeps_the_observed_control_pending_and_every_output_closed() {
    struct NoEntropy;
    impl protocol_crypto::EntropySource for NoEntropy {
        fn fill_256_bits(
            &mut self,
            _: &mut [u8; 32],
        ) -> Result<(), protocol_crypto::EntropyUnavailable> {
            Err(protocol_crypto::EntropyUnavailable)
        }
    }
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository(repository.clone(), &[&alice, &bob], 0xf0);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let record = domain_record(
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
    let before = repository.records.borrow().clone();
    assert_eq!(
        session.apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut NoEntropy
        ),
        Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
    );
    assert_eq!(*repository.records.borrow(), before);
    assert!(matches!(
        session.kernel(),
        Err(IntentError::RecoveryRequired)
    ));
    assert_eq!(
        session.recover(&mut NoEntropy),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::EntropyUnavailable
        )))
    );
    assert!(matches!(
        session.kernel(),
        Err(IntentError::RecoveryRequired)
    ));
    session.recover(&mut Entropy(0x80)).unwrap();
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn restored_ownership_transfer_cannot_be_overridden_by_the_old_recovery_root() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut session, manager) = setup(&[&alice, &bob]);
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let mut entropy = Entropy(0x60);
    let next = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let record = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::TransferOwnership {
            to: bob.subject.user,
            manager: Appointment::new(1, bob.subject, &next).unwrap(),
            host: bob.reference(session.kernel().unwrap()),
        },
        vec![],
        2,
    );
    apply_domain(&mut session, record, vec![], &mut entropy);
    let mut session = reopen(session, 0x90);
    let kernel = session.kernel().unwrap();
    let checkpoint = kernel.control_checkpoint();
    let authority = kernel.authority(DOMAIN).unwrap();
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let stale = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.subject.user,
            parents: authority.heads(),
            selected: authority.current_control().unwrap(),
            manager: Appointment::new(2, alice.subject, &manager).unwrap(),
            host: alice.reference(kernel),
            nonce: IntentNonce::from_bytes([3; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    assert_eq!(
        session.apply_control(
            ControlTransition::RecoverDomain(Box::new(stale)),
            &mut entropy
        ),
        Err(IntentError::Rule(RuleError::OwnershipUnproven))
    );
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .manager()
            .unwrap()
            .host,
        bob.subject
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identity_fork_replay_keeps_the_union_of_retirements_and_management_suspension() {
    let alice = Actor::new(10);
    let (mut session, _) = setup(&[&alice]);
    let mut entropy = Entropy(0x60);
    let device = DeviceSigningKey::generate(&mut entropy).unwrap();
    let subject = Subject {
        user: alice.subject.user,
        device: device.device_id(),
    };
    let manager =
        ManagementSigningKey::generate(ControlScope::User(subject.user), &mut entropy).unwrap();
    let registration = DeviceRegistration::sign(
        subject.user,
        EndpointId::from_bytes([0x71; 32]),
        [0x72; 32],
        &device,
    )
    .unwrap();
    for retire in [true, false] {
        let record = user_record(
            &alice,
            alice.genesis.id(),
            DeviceChanges {
                enroll: vec![registration.clone()],
                retire: CanonicalSet::new(if retire {
                    vec![alice.subject.device]
                } else {
                    vec![]
                }),
                next_manager: Some(Appointment::new(1, subject, &manager).unwrap()),
            },
            if retire { 1 } else { 2 },
        );
        session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record)),
                &mut entropy,
            )
            .unwrap();
    }
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let session = reopen(session, 0x90);
    let kernel = session.kernel().unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(
        kernel.identity(subject.user).unwrap().status(),
        ControlStatus::Fork
    );
    assert!(matches!(
        kernel.authenticate(alice.subject, &alice.device),
        Err(RuleError::DeviceRetired)
    ));
    assert!(matches!(
        kernel.authenticate(subject, &device),
        Err(RuleError::ControlFork)
    ));
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().manager(),
        Err(RuleError::ManagementHostUnavailable)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_tampered_and_rolled_back_control_evidence_never_open_a_partially_recovered_session() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository(repository.clone(), &[&alice, &bob], 0xf0);
    let old = repository.records.borrow().clone();
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let current = repository.records.borrow().clone();
    *repository.records.borrow_mut() = old;
    assert_eq!(
        session.recover(&mut Entropy(0x80)),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    );
    assert!(matches!(
        session.kernel(),
        Err(IntentError::RecoveryRequired)
    ));
    *repository.records.borrow_mut() = current.clone();
    session.recover(&mut Entropy(0x90)).unwrap();
    let entry_key = store_key().record_id(
        STORE,
        LocalRecordPurpose::SessionEntry,
        &1_u64.to_be_bytes(),
    );
    repository.records.borrow_mut().remove(&entry_key);
    assert_eq!(
        session.recover(&mut Entropy(0xa0)),
        Err(IntentError::Repository(RepositoryError::Corrupt))
    );
    *repository.records.borrow_mut() = current.clone();
    drop(session);
    repository
        .records
        .borrow_mut()
        .get_mut(&entry_key)
        .unwrap()
        .value
        .ciphertext[0] ^= 1;
    assert!(matches!(
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xb0)),
        Err(IntentError::Crypto(CryptoError::AuthenticationFailed))
    ));
    *repository.records.borrow_mut() = current.clone();
    repository.records.borrow_mut().remove(&entry_key);
    assert!(matches!(
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xb0)),
        Err(IntentError::InvalidSessionState)
    ));
    *repository.records.borrow_mut() = current;

    // Even authentic local ciphertext cannot turn a fabricated checkpoint into
    // verified control state. Every counter and frontier must match rule replay.
    let key = store_key().record_id(
        STORE,
        LocalRecordPurpose::SessionFrontier,
        b"session-frontier-v1",
    );
    let stored = repository.records.borrow()[&key].clone();
    let binding = LocalRecordBinding {
        store: STORE,
        record: key,
        revision: stored.revision,
        purpose: LocalRecordPurpose::SessionFrontier,
    };
    let plaintext =
        protocol_crypto::open_local_record(&store_key(), binding, &stored.value).unwrap();
    let mut decoder = Decoder::new(plaintext.as_bytes());
    decoder.array(4).unwrap();
    SchemaVersion::decode(&mut decoder).unwrap();
    let count = decoder.unsigned().unwrap();
    let tail = ObjectId::decode(&mut decoder).unwrap();
    decoder.array(3).unwrap();
    let checkpoint = ObjectId::decode(&mut decoder).unwrap();
    let facts = decoder.unsigned().unwrap();
    let retention = decoder.unsigned().unwrap();
    decoder.finish().unwrap();
    let last_key = store_key().record_id(
        STORE,
        LocalRecordPurpose::SessionEntry,
        &count.to_be_bytes(),
    );
    let last = repository.records.borrow()[&last_key].clone();
    let last_binding = LocalRecordBinding {
        store: STORE,
        record: last_key,
        revision: last.revision,
        purpose: LocalRecordPurpose::SessionEntry,
    };
    let last_plaintext =
        protocol_crypto::open_local_record(&store_key(), last_binding, &last.value).unwrap();
    let mut last_decoder = Decoder::new(last_plaintext.as_bytes());
    last_decoder.array(4).unwrap();
    SchemaVersion::decode(&mut last_decoder).unwrap();
    let previous: Option<ObjectId> = last_decoder.optional().unwrap();
    let mut bad_genesis = alice.genesis.clone();
    bad_genesis.signature = Ed25519Signature::from_bytes([0; 64]);
    let mut entry = Encoder::default();
    entry.array(4);
    SchemaVersion.encode(&mut entry);
    previous.unwrap().encode(&mut entry);
    entry.array(2);
    entry.unsigned(0);
    ControlTransition::InitializeUser {
        genesis: Box::new(bad_genesis),
        expected_user: alice.subject.user,
        expected_profile: IDENTITY_PROFILE,
    }
    .encode(&mut entry);
    entry.array(0);
    let entry = entry.into_bytes();
    repository
        .records
        .borrow_mut()
        .get_mut(&last_key)
        .unwrap()
        .value =
        protocol_crypto::seal_local_record(&store_key(), last_binding, &entry, &mut Entropy(0xc0))
            .unwrap();
    let mut head = Encoder::default();
    head.array(4);
    SchemaVersion.encode(&mut head);
    head.unsigned(count);
    ObjectId::for_stored_object(&entry).encode(&mut head);
    head.array(3);
    checkpoint.encode(&mut head);
    head.unsigned(facts);
    head.unsigned(retention);
    repository.records.borrow_mut().get_mut(&key).unwrap().value =
        protocol_crypto::seal_local_record(
            &store_key(),
            binding,
            &head.into_bytes(),
            &mut Entropy(0xc1),
        )
        .unwrap();
    assert!(matches!(
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xd0)),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::InvalidSignature
        )))
    ));
    repository.records.borrow_mut().insert(last_key, last);

    let mut encoder = Encoder::default();
    encoder.array(4);
    SchemaVersion.encode(&mut encoder);
    encoder.unsigned(count);
    tail.encode(&mut encoder);
    encoder.array(3);
    ObjectId::for_stored_object(&ControlCheckpoint::default().to_canonical_bytes())
        .encode(&mut encoder);
    encoder.unsigned(facts);
    encoder.unsigned(retention);
    repository.records.borrow_mut().get_mut(&key).unwrap().value =
        protocol_crypto::seal_local_record(
            &store_key(),
            binding,
            &encoder.into_bytes(),
            &mut Entropy(0xc0),
        )
        .unwrap();
    assert!(matches!(
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xd0)),
        Err(IntentError::InvalidSessionState)
    ));
}
