use resource_core::authority::{DomainGenesis, DomainRecovery};
use resource_core::identity::DeviceRegistration;
use resource_core::replication::{ReplicaDomainControlResponse, ReplicaUserControlResponse};
use resource_core::{Appointment, SignedRequest};
use resource_crypto::{DomainIndexKey, ManagementSigningKey};
use resource_types::codec::{DecodeError, WireValue};
use resource_types::control::ControlScope;
use resource_types::replication::{ReplicaDomainControlRequest, ReplicaUserControlRequest};

use super::*;

#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/conformance.rs"]
mod conformance;
#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/domain_conformance.rs"]
mod domain_conformance;
#[path = "control_evidence/intake.rs"]
mod intake;
#[path = "control_evidence/recovery.rs"]
mod recovery;
#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/round_conformance.rs"]
mod round_conformance;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_devices_only_receive_their_own_user_originals_without_domain_membership() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut source, _) = setup_repository(
        AuditedRepository {
            inner: TestRepository::default(),
            audit: audit.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let device = DeviceSigningKey::generate(&mut Entropy(0x60)).unwrap();
    let enrollment = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x61; 32]),
                    [0x62; 32],
                    &device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    let control = UserControlId::from_object_id(enrollment.object_id());
    source
        .apply_control(
            ControlTransition::ObserveUser(Box::new(enrollment.clone())),
            &mut Entropy(0x70),
        )
        .unwrap();
    assert_eq!(
        source
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
    let (mut out, _reverse) = connect(
        source.kernel().unwrap(),
        &alice,
        source.kernel().unwrap(),
        &bob,
    );
    audit.reads.set(0);
    let commits = audit.commits.get();
    assert_eq!(
        source.replica_user_control_head(&out.1, &out.0),
        Ok(control)
    );
    assert_eq!(
        source.replica_user_control_response(&out.1, &out.0, ReplicaUserControlRequest::Head),
        Ok(ReplicaUserControlResponse::Head(control))
    );
    assert_eq!(audit.reads.get(), 0);
    for (id, expected) in [
        (
            bob.genesis.id(),
            ReplicaUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
        ),
        (
            control,
            ReplicaUserControlResponse::Control(Box::new(enrollment)),
        ),
    ] {
        assert_eq!(
            source.replica_user_control_response(
                &out.1,
                &out.0,
                ReplicaUserControlRequest::Original(id),
            ),
            Ok(expected)
        );
    }
    assert_eq!(audit.reads.get(), 2);
    assert_eq!(
        source.replica_user_control_response(
            &out.1,
            &out.0,
            ReplicaUserControlRequest::Original(UserControlId::from_object_id(
                ObjectId::from_bytes([0xff; 32]),
            )),
        ),
        Ok(ReplicaUserControlResponse::Unavailable)
    );
    assert_eq!(audit.reads.get(), 2);
    for (user, id) in [
        (alice.subject.user, alice.genesis.id()),
        (UserId::from_bytes([0xff; 32]), bob.genesis.id()),
        (
            bob.subject.user,
            UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
        ),
    ] {
        assert_eq!(
            source.replica_user_control(&out.1, &out.0, user, id),
            Err(IntentError::Rule(RuleError::NotAuthorized))
        );
    }
    assert_eq!(audit.reads.get(), 2);
    source
        .check_replica_user_control(&out.1, &out.0, bob.subject.user, control)
        .unwrap();
    assert_eq!(audit.reads.get(), 2);
    out.1.close();
    assert_eq!(
        source.replica_user_control_head(&out.1, &out.0),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(
        source.replica_user_control(&out.1, &out.0, bob.subject.user, control),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(audit.reads.get(), 2);
    assert_eq!(audit.commits.get(), commits);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn user_original_io_rechecks_transport_and_uncertain_storage_blocks_even_live_sessions() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for close_during_read in [true, false] {
        let fault = Rc::new(Cell::new(None));
        let audit = Audit::default();
        let (mut source, _) = setup_repository(
            AuditedRepository {
                inner: FaultRepository {
                    inner: TestRepository::default(),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        let (out, _reverse) = connect(
            source.kernel().unwrap(),
            &alice,
            source.kernel().unwrap(),
            &bob,
        );
        let before = audit.reads.get();
        if close_during_read {
            let guard = out.0.close_on_drop();
            *audit.on_read.borrow_mut() = Some(Box::new(move || drop(guard)));
            assert_eq!(
                source.replica_user_control_response(
                    &out.1,
                    &out.0,
                    ReplicaUserControlRequest::Original(bob.genesis.id())
                ),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(audit.reads.get(), before + 1);
        } else {
            // A change to an unrelated identity leaves this device session
            // live, but a failed original transaction still closes service IO.
            let charlie = Actor::new(50);
            fault.set(Some(Fault::BeforeCommit));
            assert_eq!(
                source.apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(charlie.genesis.clone()),
                        expected_user: charlie.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x70)
                ),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            );
            assert_eq!(
                source.replica_user_control(&out.1, &out.0, bob.subject.user, bob.genesis.id()),
                Err(IntentError::RecoveryRequired)
            );
            assert_eq!(audit.reads.get(), before);
            assert_eq!(
                source.replica_user_control_head(&out.1, &out.0),
                Err(IntentError::RecoveryRequired)
            );
            assert_eq!(
                source.replica_user_control_response(
                    &out.1,
                    &out.0,
                    ReplicaUserControlRequest::Original(bob.genesis.id())
                ),
                Err(IntentError::RecoveryRequired)
            );
            assert_eq!(audit.reads.get(), before);
            source.recover(&mut Entropy(0x80)).unwrap();
            let before = audit.reads.get();
            assert_eq!(
                source.replica_user_control(&out.1, &out.0, bob.subject.user, bob.genesis.id()),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(audit.reads.get(), before);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_control_response_rejects_user_scope_tag_and_matches_strictly() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (session, mgr) = setup(&[&alice, &bob]);
    let kernel = session.kernel().unwrap();
    let other_domain = AccessDomainId::from_bytes([0xbb; 32]);
    let genesis = DomainGenesis::sign(
        other_domain,
        alice.reference(kernel),
        Appointment::new(
            0,
            alice.subject,
            &ManagementSigningKey::generate(ControlScope::Domain(other_domain), &mut Entropy(0x41))
                .unwrap(),
        )
        .unwrap(),
        alice.reference(kernel),
        DomainIndexKey::from_bytes(other_domain, [0x42; 32]).commitment(),
        IntentNonce::from_bytes([0x43; 32]),
        &alice.device,
    )
    .unwrap();
    let domain_record = domain_record(
        kernel,
        &alice,
        &mgr,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        vec![],
        0x44,
    );
    let domain_record_id = DomainControlId::from_object_id(domain_record.object_id());
    let wrong_domain_head = domain_record_id;
    let resp_ok = ReplicaDomainControlResponse::Control(Box::new(domain_record.clone()));
    assert!(resp_ok.matches_request(
        ReplicaDomainControlRequest::Original(domain_record_id),
        DOMAIN
    ));
    assert!(!resp_ok.matches_request(
        ReplicaDomainControlRequest::Original(domain_record_id),
        other_domain
    ));
    assert!(!resp_ok.matches_request(ReplicaDomainControlRequest::Head, DOMAIN));
    assert!(
        ReplicaDomainControlResponse::Head(wrong_domain_head)
            .matches_request(ReplicaDomainControlRequest::Head, DOMAIN)
    );
    assert!(
        !ReplicaDomainControlResponse::Unavailable
            .matches_request(ReplicaDomainControlRequest::Head, DOMAIN)
    );
    assert!(ReplicaDomainControlResponse::Unavailable.matches_request(
        ReplicaDomainControlRequest::Original(domain_record_id),
        DOMAIN
    ));
    assert!(
        !ReplicaDomainControlResponse::Genesis(Box::new(genesis))
            .matches_request(ReplicaDomainControlRequest::Head, other_domain)
    );

    // Re-sign an identical DomainProposal Request under ControlScope::User and embed in envelope tag 2.
    let mut forged_body = domain_record.request.body.clone();
    forged_body.scope = ControlScope::User(alice.subject.user);
    let mut forged = domain_record;
    forged.request = SignedRequest::sign(forged_body, &alice.device).unwrap();
    let mut bytes = vec![0x83, 1, 2];
    bytes.extend_from_slice(&forged.to_canonical_bytes());
    assert_eq!(
        ReplicaDomainControlResponse::from_canonical_bytes(&bytes),
        Err(DecodeError::InvalidValue)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_control_serves_recovery_originals_and_rechecks_callback_and_storage_barriers() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for close_during_read in [true, false] {
        let fault = Rc::new(Cell::new(None));
        let audit = Audit::default();
        let (mut source, mgr) = setup_repository(
            AuditedRepository {
                inner: FaultRepository {
                    inner: TestRepository::default(),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        set_member(
            &mut source,
            &alice,
            &mgr,
            bob.subject.user,
            Some(Role::Viewer),
            vec![],
            0x50,
        );
        let head = source
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        let make_rot = |nonce: u8| {
            let kernel = source.kernel().unwrap();
            let dist = kernel
                .prepare_key_distribution(
                    &alice.caller(kernel),
                    DOMAIN,
                    PROFILE,
                    IntentNonce::from_bytes([nonce; 32]),
                    &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                    &mut Entropy(nonce),
                )
                .unwrap()
                .distribution()
                .clone();
            domain_record(
                kernel,
                &alice,
                &mgr,
                DomainChange::RotateSecret {
                    distribution: Box::new(dist),
                },
                vec![],
                nonce,
            )
        };
        let fa = make_rot(0x51);
        let fb = make_rot(0x52);
        let fa_id = DomainControlId::from_object_id(fa.object_id());
        let fb_id = DomainControlId::from_object_id(fb.object_id());
        for rec in [fa, fb] {
            source
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(rec)),
                    &mut Entropy(0x53),
                )
                .unwrap();
        }
        let rec_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x54))
                .unwrap();
        let rec = DomainRecovery::sign(
            DomainRecovery {
                domain: DOMAIN,
                owner: alice.subject.user,
                parents: CanonicalSet::new(vec![fa_id, fb_id]),
                selected: head,
                manager: Appointment::new(1, alice.subject, &rec_mgr).unwrap(),
                host: alice.reference(source.kernel().unwrap()),
                nonce: IntentNonce::from_bytes([0x55; 32]),
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            &alice.root,
        )
        .unwrap();
        let rec_id = rec.id();
        assert_ne!(rec_id, head);
        source
            .apply_control(
                ControlTransition::RecoverDomain(Box::new(rec.clone())),
                &mut Entropy(0x56),
            )
            .unwrap();

        let (link, _reverse) = connect(
            source.kernel().unwrap(),
            &alice,
            source.kernel().unwrap(),
            &bob,
        );
        let view = source
            .open_replica_domain_control(&link.1, &link.0, DOMAIN)
            .unwrap();
        assert_eq!(
            source.replica_domain_control_response(
                &view,
                &link.0,
                ReplicaDomainControlRequest::Original(rec_id),
            ),
            Ok(ReplicaDomainControlResponse::Recovery(Box::new(rec)))
        );

        let before = audit.reads.get();
        if close_during_read {
            let guard = link.0.close_on_drop();
            *audit.on_read.borrow_mut() = Some(Box::new(move || drop(guard)));
            assert_eq!(
                source.replica_domain_control_response(
                    &view,
                    &link.0,
                    ReplicaDomainControlRequest::Original(rec_id),
                ),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(audit.reads.get(), before + 1);
        } else {
            let charlie = Actor::new(50);
            fault.set(Some(Fault::BeforeCommit));
            assert_eq!(
                source.apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(charlie.genesis.clone()),
                        expected_user: charlie.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x57),
                ),
                Err(IntentError::Repository(RepositoryError::Unavailable))
            );
            for call in [
                source
                    .open_replica_domain_control(&link.1, &link.0, DOMAIN)
                    .map(|_| ()),
                source
                    .replica_domain_control_head(&view, &link.0)
                    .map(|_| ()),
                source.check_replica_domain_control(&view, &link.0, rec_id),
                source
                    .replica_domain_control(&view, &link.0, rec_id)
                    .map(|_| ()),
                source
                    .replica_domain_control_response(
                        &view,
                        &link.0,
                        ReplicaDomainControlRequest::Original(rec_id),
                    )
                    .map(|_| ()),
            ] {
                assert_eq!(call, Err(IntentError::RecoveryRequired));
            }
            assert_eq!(audit.reads.get(), before);
        }
    }
}
