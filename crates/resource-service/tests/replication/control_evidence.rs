use resource_core::authority::{DomainGenesis, DomainProposal, DomainRecovery};
use resource_core::identity::{DeviceRegistration, UserGenesis};
use resource_core::replication::{
    ReplicaDomainControlResponse, ReplicaDomainUserControlResponse, ReplicaUserControlResponse,
};
use resource_core::{Appointment, ControlRecord, SignedRequest, Subject};
use resource_crypto::{DomainIndexKey, ManagementSigningKey};
use resource_service::{ControlEvidence, ControlEvidenceKey, ResourceHost};
use resource_types::codec::{DecodeError, WireValue};
use resource_types::control::ControlScope;
use resource_types::replication::{
    ReplicaDomainControlRequest, ReplicaDomainUserControlRequest, ReplicaUserControlRequest,
};

use super::*;

#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/conformance.rs"]
mod conformance;
#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/domain_conformance.rs"]
mod domain_conformance;
#[path = "control_evidence/domain_round.rs"]
mod domain_round;
#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/domain_round_conformance.rs"]
mod domain_round_conformance;
#[cfg(not(target_arch = "wasm32"))]
#[path = "control_evidence/domain_user_conformance.rs"]
mod domain_user_conformance;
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_user_control_response_enforces_strict_schema_one_heads_and_user_scope() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let alice_id = alice.genesis.id();
    let bob_id = bob.genesis.id();

    let mut empty_heads = vec![0x83, 1, 0, 0x80];
    assert_eq!(
        ReplicaDomainUserControlResponse::from_canonical_bytes(&empty_heads),
        Err(DecodeError::InvalidValue)
    );
    empty_heads[1] = 2;
    assert_eq!(
        ReplicaDomainUserControlResponse::from_canonical_bytes(&empty_heads),
        Err(DecodeError::UnsupportedProfile)
    );

    let heads_resp = ReplicaDomainUserControlResponse::Heads(CanonicalSet::new(vec![alice_id]));
    let encoded_heads = heads_resp.to_canonical_bytes();
    assert_eq!(
        ReplicaDomainUserControlResponse::from_canonical_bytes(&encoded_heads),
        Ok(heads_resp.clone())
    );
    assert!(heads_resp.matches_request(ReplicaDomainUserControlRequest::Heads, alice.subject.user));
    assert!(!heads_resp.matches_request(
        ReplicaDomainUserControlRequest::Original(alice_id),
        alice.subject.user
    ));
    assert!(
        ReplicaDomainUserControlResponse::Unavailable
            .matches_request(ReplicaDomainUserControlRequest::Heads, alice.subject.user)
    );
    assert!(
        ReplicaDomainUserControlResponse::Unavailable.matches_request(
            ReplicaDomainUserControlRequest::Original(alice_id),
            alice.subject.user
        )
    );

    let gen_resp = ReplicaDomainUserControlResponse::Genesis(Box::new(alice.genesis.clone()));
    assert!(gen_resp.matches_request(
        ReplicaDomainUserControlRequest::Original(alice_id),
        alice.subject.user
    ));
    assert!(!gen_resp.matches_request(
        ReplicaDomainUserControlRequest::Original(alice_id),
        bob.subject.user
    ));
    assert!(!gen_resp.matches_request(
        ReplicaDomainUserControlRequest::Original(bob_id),
        alice.subject.user
    ));
    assert!(!gen_resp.matches_request(ReplicaDomainUserControlRequest::Heads, alice.subject.user));

    let enrollment = user_record(
        &alice,
        alice_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        0x11,
    );
    let mut forged_body = enrollment.request.body.clone();
    forged_body.scope = ControlScope::Domain(DOMAIN);
    let mut forged = enrollment;
    forged.request = SignedRequest::sign(forged_body, &alice.device).unwrap();
    let mut bytes = vec![0x83, 1, 2];
    bytes.extend_from_slice(&forged.to_canonical_bytes());
    assert_eq!(
        ReplicaDomainUserControlResponse::from_canonical_bytes(&bytes),
        Err(DecodeError::InvalidValue)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_user_control_serves_participants_and_removed_authors_with_zero_cross_space_oracle() {
    use resource_core::identity::UserRecovery;

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let dave = Actor::new(70);
    let erin = Actor::new(90);
    let mallory = Actor::new(110);

    let audit = Audit::default();
    let fault = Rc::new(Cell::new(None));
    let (mut source, mgr) = setup_repository(
        AuditedRepository {
            inner: FaultRepository {
                inner: TestRepository::default(),
                fault: fault.clone(),
            },
            audit: audit.clone(),
        },
        &[&alice, &bob, &carol, &dave, &mallory],
        0xf0,
    );
    for user in [bob.subject.user, carol.subject.user, dave.subject.user] {
        set_member_ready(
            &mut source,
            &alice,
            &mgr,
            user,
            Some(Role::Viewer),
            vec![],
            user.as_bytes()[0],
        );
    }
    // Remove Dave and seal removal: Dave leaves current members() but stays a domain participant.
    set_member_ready(
        &mut source,
        &alice,
        &mgr,
        dave.subject.user,
        None,
        vec![],
        0x77,
    );
    // Erin has SetMember(Some) observed (WaitingSeal) but has no Identity retained in Kernel.
    set_member(
        &mut source,
        &alice,
        &mgr,
        erin.subject.user,
        Some(Role::Viewer),
        vec![],
        0x78,
    );

    // Other-Space setup on the same server owning Mallory.
    let other_domain = AccessDomainId::from_bytes([0xde; 32]);
    let other_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(other_domain), &mut Entropy(0x79))
            .unwrap();
    let other_gen = DomainGenesis::sign(
        other_domain,
        alice.reference(source.kernel().unwrap()),
        Appointment::new(0, alice.subject, &other_mgr).unwrap(),
        alice.reference(source.kernel().unwrap()),
        DomainIndexKey::from_bytes(other_domain, [0x7a; 32]).commitment(),
        IntentNonce::from_bytes([0x7b; 32]),
        &alice.device,
    )
    .unwrap();
    source
        .apply_control(
            ControlTransition::CreateDomain(Box::new(other_gen)),
            &mut Entropy(0x7c),
        )
        .unwrap();
    let add_mallory = ControlRecord::sign(
        SignedRequest::sign(
            resource_core::Request {
                scope: ControlScope::Domain(other_domain),
                predecessor: source
                    .kernel()
                    .unwrap()
                    .authority(other_domain)
                    .unwrap()
                    .current_control()
                    .unwrap(),
                term: 0,
                requester: alice.reference(source.kernel().unwrap()),
                nonce: IntentNonce::from_bytes([0x7d; 32]),
                action: DomainProposal {
                    change: DomainChange::SetMember {
                        user: mallory.subject.user,
                        role: Some(Role::Viewer),
                    },
                    seal: seal_index(source.kernel().unwrap(), vec![]).commitment(),
                },
            },
            &alice.device,
        )
        .unwrap(),
        alice.reference(source.kernel().unwrap()),
        &other_mgr,
    )
    .unwrap();
    source
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_mallory)),
            &mut Entropy(0x7e),
        )
        .unwrap();

    // Fork Carol's identity, then merge via UserRecovery.
    let enroll_dev = |seed: u8| {
        let key = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
        user_record(
            &carol,
            carol.genesis.id(),
            DeviceChanges {
                enroll: vec![
                    DeviceRegistration::sign(
                        carol.subject.user,
                        EndpointId::from_bytes([seed; 32]),
                        [seed; 32],
                        &key,
                    )
                    .unwrap(),
                ],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            seed,
        )
    };
    let c_a = enroll_dev(0x81);
    let c_b = enroll_dev(0x82);
    let c_a_id = UserControlId::from_object_id(c_a.object_id());
    let c_b_id = UserControlId::from_object_id(c_b.object_id());
    for rec in [&c_a, &c_b] {
        source
            .apply_control(
                ControlTransition::ObserveUser(Box::new(rec.clone())),
                &mut Entropy(0x83),
            )
            .unwrap();
    }

    let (link, _rev) = connect(
        source.kernel().unwrap(),
        &alice,
        source.kernel().unwrap(),
        &bob,
    );
    let view = source
        .open_replica_domain_control(&link.1, &link.0, DOMAIN)
        .unwrap();
    let reads_before = audit.reads.get();
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            carol.subject.user,
            ReplicaDomainUserControlRequest::Heads,
        ),
        Ok(ReplicaDomainUserControlResponse::Heads(CanonicalSet::new(
            vec![c_a_id, c_b_id]
        )))
    );
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            dave.subject.user,
            ReplicaDomainUserControlRequest::Heads,
        ),
        Ok(ReplicaDomainUserControlResponse::Heads(CanonicalSet::new(
            vec![dave.genesis.id()]
        )))
    );
    assert_eq!(audit.reads.get(), reads_before);
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            carol.subject.user,
            ReplicaDomainUserControlRequest::Original(c_a_id),
        ),
        Ok(ReplicaDomainUserControlResponse::Control(Box::new(c_a)))
    );
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            dave.subject.user,
            ReplicaDomainUserControlRequest::Original(dave.genesis.id()),
        ),
        Ok(ReplicaDomainUserControlResponse::Genesis(Box::new(
            dave.genesis.clone()
        )))
    );
    assert_eq!(audit.reads.get(), reads_before + 2);

    // Unsynced participant Erin and cross-Space Mallory MUST yield Unavailable with zero repo IO.
    let zero_io_base = audit.reads.get();
    for (target_user, id) in [
        (erin.subject.user, erin.genesis.id()),
        (mallory.subject.user, mallory.genesis.id()),
        (
            carol.subject.user,
            UserControlId::from_object_id(ObjectId::from_bytes([0xee; 32])),
        ),
    ] {
        if target_user != carol.subject.user {
            assert_eq!(
                source.replica_domain_user_control_response(
                    &view,
                    &link.0,
                    target_user,
                    ReplicaDomainUserControlRequest::Heads,
                ),
                Ok(ReplicaDomainUserControlResponse::Unavailable)
            );
        }
        assert_eq!(
            source.replica_domain_user_control_response(
                &view,
                &link.0,
                target_user,
                ReplicaDomainUserControlRequest::Original(id),
            ),
            Ok(ReplicaDomainUserControlResponse::Unavailable)
        );
    }
    assert_eq!(audit.reads.get(), zero_io_base);

    // Recover Carol fork, verify view invalidation + new view recovery head.
    let c_mgr =
        ManagementSigningKey::generate(ControlScope::User(carol.subject.user), &mut Entropy(0x84))
            .unwrap();
    let c_rec = UserRecovery::sign(
        CanonicalSet::new(vec![c_a_id, c_b_id]),
        c_a_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![]),
            next_manager: Some(Appointment::new(1, carol.subject, &c_mgr).unwrap()),
        },
        IntentNonce::from_bytes([0x85; 32]),
        &carol.root,
    )
    .unwrap();
    let c_rec_id = c_rec.id();
    source
        .apply_control(
            ControlTransition::RecoverUser(Box::new(c_rec.clone())),
            &mut Entropy(0x86),
        )
        .unwrap();
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            mallory.subject.user,
            ReplicaDomainUserControlRequest::Heads,
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    let view = source
        .open_replica_domain_control(&link.1, &link.0, DOMAIN)
        .unwrap();
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            carol.subject.user,
            ReplicaDomainUserControlRequest::Heads,
        ),
        Ok(ReplicaDomainUserControlResponse::Heads(CanonicalSet::new(
            vec![c_rec_id]
        )))
    );
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            carol.subject.user,
            ReplicaDomainUserControlRequest::Original(c_rec_id),
        ),
        Ok(ReplicaDomainUserControlResponse::Recovery(Box::new(c_rec)))
    );

    // Lock fails closed even for non-participant Mallory (never degrades to Unavailable).
    source.lock().unwrap();
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            mallory.subject.user,
            ReplicaDomainUserControlRequest::Heads,
        ),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!(
        source.replica_domain_user_control_response(
            &view,
            &link.0,
            mallory.subject.user,
            ReplicaDomainUserControlRequest::Original(mallory.genesis.id()),
        ),
        Err(IntentError::Rule(RuleError::Locked))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn foreign_participant_intake_bootstraps_on_onboarded_store_preserves_session_and_rejects_bad_anchors()
 {
    use resource_identity::RecoveryCard;
    use resource_service::{
        KeyHostInteraction, RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialHost,
        RecoveryMaterialReceipt, RecoverySetupRequest, ReplicaUserControlRoundInput,
        ReplicaUserControlStep,
    };

    struct TestCardHost {
        card: Option<resource_identity::RecoveryCardBytes>,
        target: RecoveryTargetId,
    }

    impl RecoveryMaterialHost for TestCardHost {
        fn target(&self) -> RecoveryTargetId {
            self.target
        }

        fn provision(
            &mut self,
            request: RecoverySetupRequest,
            _: KeyHostInteraction,
            entropy: &mut impl EntropySource,
        ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
            let card = RecoveryCard::generate(request.operation, request.profile, entropy)
                .map_err(|_| RecoveryMaterialError::Unavailable)?;
            self.card = Some(card.expose_bytes());
            Ok(RecoveryMaterial::from_persisted_card(self.target, card))
        }

        fn read(
            &mut self,
            _: RecoveryMaterialReceipt,
            _: KeyHostInteraction,
        ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
            Err(RecoveryMaterialError::UnknownMaterial)
        }
    }

    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let target = RecoveryTargetId::from_bytes([0x81; 32]);
    let mut setup_session = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0x91),
    )
    .unwrap();
    setup_session
        .begin_user_setup(
            RecoverySetupRequest {
                target,
                operation: OperationId::from_bytes([0x82; 32]),
                profile: IDENTITY_PROFILE,
            },
            &mut Entropy(0x92),
        )
        .unwrap();
    let req = setup_session.begin_recovery_material_request().unwrap();
    let mut card_host = TestCardHost { card: None, target };
    let mat = req
        .resolve(
            &mut card_host,
            KeyHostInteraction::UserInitiated,
            &mut Entropy(0x93),
        )
        .unwrap();
    let mat = setup_session
        .complete_recovery_material_request(req, Ok(mat), &mut Entropy(0x94))
        .unwrap();
    let mut host = ResourceHost::from_session(setup_session);
    let alice_id = host
        .initialize_user_setup(&mat, EndpointId::from_bytes([0x95; 32]), &mut Entropy(0x96))
        .unwrap();
    let alice_sub = alice_id.subject;
    assert!(
        host.session()
            .unwrap()
            .user_setup_status()
            .unwrap()
            .unwrap()
            .identity
            .is_some()
    );

    // Initialize bob in receiver and alice in a peer kernel to build an authenticated DeviceSession.
    let mut alice_side = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0x97),
    )
    .unwrap();
    let alice_genesis = match host
        .session()
        .unwrap()
        .local_control_evidence(ControlEvidenceKey::User(alice_sub.user, alice_id.genesis))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::UserGenesis(g) => *g,
        _ => unreachable!(),
    };
    alice_side
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: Box::new(alice_genesis),
                expected_user: alice_sub.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut Entropy(0x98),
        )
        .unwrap();
    host.session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: Box::new(bob.genesis.clone()),
                expected_user: bob.subject.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut Entropy(0x99),
        )
        .unwrap();
    alice_side
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: Box::new(bob.genesis.clone()),
                expected_user: bob.subject.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut Entropy(0x99),
        )
        .unwrap();

    let c_conn = AuthenticatedConnection::new(
        EndpointId::from_bytes([0x95; 32]),
        bob.genesis.device.endpoint,
        SessionRole::Initiator,
    );
    let p_conn = AuthenticatedConnection::new(
        bob.genesis.device.endpoint,
        EndpointId::from_bytes([0x95; 32]),
        SessionRole::Responder,
    );
    let (local_sess, _) = host
        .with_local_device(|receiver, caller, alice_dev| {
            let rk = receiver.kernel()?;
            let ak = alice_side.kernel()?;
            let rs =
                rk.begin_device_session(caller, &c_conn, PROFILE, bob.subject, &mut Entropy(0x9a))?;
            let ps = ak.begin_device_session(
                &bob.caller(ak),
                &p_conn,
                PROFILE,
                alice_sub,
                &mut Entropy(0x9b),
            )?;
            let rp = rs.hello().clone();
            let rq = rk.prove_device_session(rs, ps.hello(), alice_dev)?;
            let pq = ak.prove_device_session(ps, &rp, &bob.device)?;
            let rr = rq.proof().clone();
            Ok((
                rk.finish_device_session(rq, pq.proof())?,
                ak.finish_device_session(pq, &rr)?,
            ))
        })
        .unwrap();
    let receiver = host.session_mut().unwrap();

    // Wrong-profile foreign genesis must be rejected.
    let bad_profile_genesis = UserGenesis::sign(
        IdentityProfileId::from_bytes([0xee; 32]),
        carol.genesis.device.clone(),
        carol.genesis.manager.clone(),
        carol.genesis.recovery_public_key,
        &carol.root,
    )
    .unwrap();
    let bad_profile_id = bad_profile_genesis.id();
    let c1_key = DeviceSigningKey::generate(&mut Entropy(0x51)).unwrap();
    let c1 = user_record(
        &carol,
        carol.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    carol.subject.user,
                    EndpointId::from_bytes([0x51; 32]),
                    [0x51; 32],
                    &c1_key,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        0x51,
    );
    let c1_id = UserControlId::from_object_id(c1.object_id());

    let mut wrong_round = receiver
        .begin_domain_user_control_round(
            &local_sess,
            &c_conn,
            DOMAIN,
            carol.subject.user,
            &CanonicalSet::new(vec![bad_profile_id]),
        )
        .unwrap();
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut wrong_round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut NoEntropy,
        ),
        Ok(ReplicaUserControlStep::Fetch(bad_profile_id))
    );
    assert_eq!(
        receiver.supply_domain_user_control(
            &mut wrong_round,
            &local_sess,
            &c_conn,
            DOMAIN,
            bad_profile_id,
            ReplicaDomainUserControlResponse::Genesis(Box::new(bad_profile_genesis)),
        ),
        Err(IntentError::Rule(RuleError::WrongScope))
    );

    // Valid foreign bootstrap + chain on onboarded store succeeds and preserves DeviceSession.
    let discovery = receiver
        .begin_domain_user_control_discovery(&local_sess, &c_conn, DOMAIN, carol.subject.user)
        .unwrap();
    assert_eq!(
        receiver.check_domain_user_control_discovery(
            &discovery,
            &local_sess,
            &c_conn,
            AccessDomainId::from_bytes([0xff; 32])
        ),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    let mut round = receiver
        .start_domain_user_control_round(
            discovery,
            &local_sess,
            &c_conn,
            DOMAIN,
            &CanonicalSet::new(vec![c1_id]),
        )
        .unwrap();
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut NoEntropy
        ),
        Ok(ReplicaUserControlStep::Fetch(c1_id))
    );
    assert_eq!(
        receiver.supply_domain_user_control(
            &mut round,
            &local_sess,
            &c_conn,
            DOMAIN,
            c1_id,
            ReplicaDomainUserControlResponse::Control(Box::new(c1)),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut NoEntropy
        ),
        Ok(ReplicaUserControlStep::Fetch(carol.genesis.id()))
    );
    assert_eq!(
        receiver.supply_domain_user_control(
            &mut round,
            &local_sess,
            &c_conn,
            DOMAIN,
            carol.genesis.id(),
            ReplicaDomainUserControlResponse::Genesis(Box::new(carol.genesis.clone())),
        ),
        Ok(ReplicaUserControlRoundInput::Staged)
    );
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut Entropy(0x9c)
        ),
        Ok(ReplicaUserControlStep::Retained(carol.genesis.id()))
    );
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut Entropy(0x9d)
        ),
        Ok(ReplicaUserControlStep::Retained(c1_id))
    );
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut NoEntropy
        ),
        Ok(ReplicaUserControlStep::Complete)
    );
    receiver
        .kernel()
        .unwrap()
        .check_device_session(&local_sess, &c_conn)
        .unwrap();
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .identity(carol.subject.user)
            .unwrap()
            .current_control(),
        Ok(c1_id)
    );
    assert!(
        receiver
            .user_setup_status()
            .unwrap()
            .unwrap()
            .identity
            .is_some()
    );

    // Established participant rejects anchor replacement.
    let replacement = UserGenesis::sign(
        IDENTITY_PROFILE,
        DeviceRegistration::sign(
            carol.subject.user,
            EndpointId::from_bytes([0xfa; 32]),
            [0xfa; 32],
            &DeviceSigningKey::generate(&mut Entropy(0xfa)).unwrap(),
        )
        .unwrap(),
        Appointment::new(
            0,
            Subject {
                user: carol.subject.user,
                device: carol.subject.device,
            },
            &ManagementSigningKey::generate(
                ControlScope::User(carol.subject.user),
                &mut Entropy(0xfb),
            )
            .unwrap(),
        )
        .unwrap(),
        carol.root.recovery_public_key(),
        &carol.root,
    )
    .unwrap();
    let rep_id = replacement.id();
    let mut replace_round = receiver
        .begin_domain_user_control_round(
            &local_sess,
            &c_conn,
            DOMAIN,
            carol.subject.user,
            &CanonicalSet::new(vec![rep_id]),
        )
        .unwrap();
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut replace_round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut NoEntropy
        ),
        Ok(ReplicaUserControlStep::Fetch(rep_id))
    );
    assert_eq!(
        receiver.supply_domain_user_control(
            &mut replace_round,
            &local_sess,
            &c_conn,
            DOMAIN,
            rep_id,
            ReplicaDomainUserControlResponse::Genesis(Box::new(replacement)),
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );

    // Advancing peer_user (Bob) completes multi-step commit while retiring new DeviceSession creation.
    let b1_key = DeviceSigningKey::generate(&mut Entropy(0x52)).unwrap();
    let b1 = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x52; 32]),
                    [0x52; 32],
                    &b1_key,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        0x52,
    );
    let b1_id = UserControlId::from_object_id(b1.object_id());
    let b2_key = DeviceSigningKey::generate(&mut Entropy(0x53)).unwrap();
    let b2 = user_record(
        &bob,
        b1_id,
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x53; 32]),
                    [0x53; 32],
                    &b2_key,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        0x53,
    );
    let b2_id = UserControlId::from_object_id(b2.object_id());
    let mut bob_round = receiver
        .begin_domain_user_control_round(
            &local_sess,
            &c_conn,
            DOMAIN,
            bob.subject.user,
            &CanonicalSet::new(vec![b2_id]),
        )
        .unwrap();
    for (expected, resp) in [
        (
            b2_id,
            ReplicaDomainUserControlResponse::Control(Box::new(b2)),
        ),
        (
            b1_id,
            ReplicaDomainUserControlResponse::Control(Box::new(b1)),
        ),
    ] {
        assert_eq!(
            receiver.advance_domain_user_control(
                &mut bob_round,
                &local_sess,
                &c_conn,
                DOMAIN,
                &mut NoEntropy
            ),
            Ok(ReplicaUserControlStep::Fetch(expected))
        );
        assert_eq!(
            receiver.supply_domain_user_control(
                &mut bob_round,
                &local_sess,
                &c_conn,
                DOMAIN,
                expected,
                resp,
            ),
            Ok(ReplicaUserControlRoundInput::Staged)
        );
    }
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut bob_round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut Entropy(0x9e)
        ),
        Ok(ReplicaUserControlStep::Retained(b1_id))
    );
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut bob_round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut Entropy(0x9f)
        ),
        Ok(ReplicaUserControlStep::Retained(b2_id))
    );
    assert_eq!(
        receiver.advance_domain_user_control(
            &mut bob_round,
            &local_sess,
            &c_conn,
            DOMAIN,
            &mut NoEntropy
        ),
        Ok(ReplicaUserControlStep::Complete)
    );
    assert_eq!(
        receiver
            .begin_domain_user_control_discovery(&local_sess, &c_conn, DOMAIN, carol.subject.user)
            .map(|_| ()),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
}
