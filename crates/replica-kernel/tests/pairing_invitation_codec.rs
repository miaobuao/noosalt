use protocol_crypto::{
    CeremonySecret, DeviceSigner, DeviceSigningKey, DomainIndexKey, HpkeReceivingKey,
    ManagementSigningKey,
};
use protocol_types::codec::{DecodeError, Encoder, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::replication::SessionRole;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use replica_kernel::replication::{
    AuthenticatedConnection, DomainInvitationV1, InvitationChallenge, InvitationClaimRequest,
    InvitationClaimResponse, InvitationHello, InvitationTranscript, ManagementSubmitRequest,
    ManagementSubmitResponse, PairingApproverChallenge, PairingApproverProof, PairingEnrolleeHello,
    PairingEnrolleeProof, PairingOfferV1, PairingPollRequest, PairingPollResponse,
    PairingTranscript, prove_invitation_claim, prove_pairing_enrollee, verify_invitation_claim,
    verify_pairing_approver_proof,
};
use replica_kernel::*;

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "model/support.rs"]
mod support;
use support::*;

fn roundtrip<T: WireValue + Eq + std::fmt::Debug>(value: &T) -> Vec<u8> {
    let bytes = value.to_canonical_bytes();
    let decoded = T::from_canonical_bytes(&bytes).expect("valid canonical decode");
    assert_eq!(&decoded, value);

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(T::from_canonical_bytes(&trailing).is_err());
    bytes
}

fn bad_schema_bytes(len: u64) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(len);
    encoder.unsigned(2);
    encoder.into_bytes()
}

fn user_management_record_on(
    kernel: &Kernel,
    actor: &Actor,
    predecessor: UserControlId,
    changes: DeviceChanges,
    nonce_seed: u8,
) -> ControlRecord<DeviceChanges> {
    let requester = DeviceRef {
        subject: actor.subject(),
        control: predecessor,
    };
    let request = SignedRequest::sign(
        Request {
            scope: ControlScope::User(actor.user),
            predecessor,
            term: 0,
            requester,
            nonce: IntentNonce::from_bytes([nonce_seed; 32]),
            action: changes,
        },
        &actor.device,
    )
    .unwrap();
    let caller = actor.caller(kernel);
    kernel
        .sign_user_control_candidate(&caller, request, &actor.manager)
        .unwrap()
}

fn user_management_record(
    actor: &Actor,
    predecessor: UserControlId,
    changes: DeviceChanges,
    nonce_seed: u8,
) -> ControlRecord<DeviceChanges> {
    let mut kernel = Kernel::new(&mut Entropy(0xa1)).unwrap();
    kernel.add_identity(actor.identity()).unwrap();
    user_management_record_on(&kernel, actor, predecessor, changes, nonce_seed)
}

fn user_control_evidence(actor: &Actor) -> Vec<ControlEvidence> {
    vec![ControlEvidence::UserGenesis(Box::new(
        actor.genesis.clone(),
    ))]
}

#[test]
fn pairing_invitation_and_management_wire_codecs_are_strict() {
    let alice = Actor::new(0x10);
    let mut entropy = Entropy(0x20);
    let secret_bytes = [0x42; 32];
    let pairing_secret = CeremonySecret::from_bytes(secret_bytes);
    let inv_secret = CeremonySecret::from_bytes([0x55; 32]);

    let approver_ref = DeviceRef {
        subject: alice.subject(),
        control: alice.genesis.id(),
    };
    let approver_endpoint = alice.genesis.device.endpoint;
    let offer = PairingOfferV1::sign(
        pairing_secret,
        PROFILE,
        IDENTITY_PROFILE,
        alice.user,
        approver_ref,
        approver_endpoint,
        &alice.device,
    )
    .unwrap();
    let offer_bytes = roundtrip(&offer);
    assert!(PairingOfferV1::from_canonical_bytes(&bad_schema_bytes(9)).is_err());

    // Tamper secret bytes without updating ceremony id -> InvalidValue
    let mut bad_offer_encoder = Encoder::default();
    bad_offer_encoder.array(9);
    protocol_types::codec::SchemaVersion.encode(&mut bad_offer_encoder);
    offer.ceremony.encode(&mut bad_offer_encoder);
    bad_offer_encoder.bytes(&[0x99; 32]);
    offer.protocol_profile.encode(&mut bad_offer_encoder);
    offer.identity_profile.encode(&mut bad_offer_encoder);
    offer.user.encode(&mut bad_offer_encoder);
    offer.approver.encode(&mut bad_offer_encoder);
    offer.approver_endpoint.encode(&mut bad_offer_encoder);
    offer.signature.encode(&mut bad_offer_encoder);
    assert_eq!(
        PairingOfferV1::from_canonical_bytes(&bad_offer_encoder.into_bytes()),
        Err(DecodeError::InvalidValue)
    );
    assert!(!offer_bytes.is_empty());

    let enrollee_ep = EndpointId::from_bytes([0x31; 32]);
    let enrollee_key = DeviceSigningKey::generate(&mut entropy).unwrap();
    let enrollee_recv = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let registration = DeviceRegistration::sign(
        alice.user,
        enrollee_ep,
        enrollee_recv.public_key(),
        &enrollee_key,
    )
    .unwrap();

    let hello = PairingEnrolleeHello {
        ceremony: offer.ceremony,
        protocol_profile: PROFILE,
        identity_profile: IDENTITY_PROFILE,
        user: alice.user,
        approver: approver_ref,
        registration: registration.clone(),
        enrollee_challenge: [0x11; 32],
    };
    roundtrip(&hello);

    let challenge = PairingApproverChallenge {
        ceremony: offer.ceremony,
        approver_endpoint,
        approver_challenge: [0x22; 32],
    };
    let ch_bytes = roundtrip(&challenge);
    assert!(ch_bytes.len() <= PairingApproverChallenge::ENCODED_LEN);

    let transcript = PairingTranscript {
        ceremony: offer.ceremony,
        protocol_profile: PROFILE,
        identity_profile: IDENTITY_PROFILE,
        user: alice.user,
        approver: approver_ref,
        approver_endpoint,
        approver_challenge: [0x22; 32],
        registration: registration.clone(),
        enrollee_challenge: [0x11; 32],
    };
    roundtrip(&transcript);

    let enrollee_proof = PairingEnrolleeProof {
        transcript: transcript.clone(),
        device_signature: Ed25519Signature::from_bytes([0x01; 64]),
        ceremony_mac: [0x02; 32],
    };
    roundtrip(&enrollee_proof);

    let approver_proof = PairingApproverProof {
        transcript,
        approver_signature: Ed25519Signature::from_bytes([0x03; 64]),
    };
    roundtrip(&approver_proof);

    assert_eq!(
        roundtrip(&PairingPollRequest::Poll).len(),
        PairingPollRequest::ENCODED_LEN
    );
    let mut bad_poll_req = Encoder::default();
    bad_poll_req.array(2);
    protocol_types::codec::SchemaVersion.encode(&mut bad_poll_req);
    bad_poll_req.unsigned(9);
    assert!(PairingPollRequest::from_canonical_bytes(&bad_poll_req.into_bytes()).is_err());

    for resp in [
        PairingPollResponse::PendingApproval,
        PairingPollResponse::PendingManagementHost {
            host: alice.subject(),
        },
        PairingPollResponse::Enrolled {
            controls: user_control_evidence(&alice),
        },
        PairingPollResponse::Rejected,
    ] {
        roundtrip(&resp);
    }
    assert_eq!(
        PairingPollResponse::from_canonical_bytes(
            &PairingPollResponse::Enrolled { controls: vec![] }.to_canonical_bytes()
        ),
        Err(DecodeError::InvalidValue)
    );

    // Invitation codecs
    let space = SpaceId::from_bytes([0x77; 32]);
    let domain = space.default_domain();
    let gen_id = DomainControlId::from_object_id(ObjectId::from_bytes([0x88; 32]));
    let bob = Actor::new(0x30);
    let targeted_action = GrantAction::AdmitMember {
        domain,
        domain_genesis: gen_id,
        space: Some(space),
        role: Role::Editor,
        include_history: true,
        audience: GrantAudience::Targeted(bob.user),
    };
    let invitation = DomainInvitationV1::sign(
        inv_secret,
        PROFILE,
        approver_ref,
        approver_endpoint,
        user_control_evidence(&alice),
        Some(1_900_000_000),
        targeted_action.clone(),
        &alice.device,
    )
    .unwrap();
    roundtrip(&invitation);
    roundtrip(&invitation.grant);
    roundtrip(&GrantAudience::Open { max_uses: None });
    roundtrip(&GrantAudience::Open { max_uses: Some(5) });

    // Role::Owner disallowed in sign and decode
    assert_eq!(
        DomainInvitationV1::sign(
            CeremonySecret::from_bytes([0x56; 32]),
            PROFILE,
            approver_ref,
            approver_endpoint,
            user_control_evidence(&alice),
            None,
            GrantAction::AdmitMember {
                domain,
                domain_genesis: gen_id,
                space: Some(space),
                role: Role::Owner,
                include_history: false,
                audience: GrantAudience::Open { max_uses: None },
            },
            &alice.device,
        ),
        Err(RuleError::InvalidChange)
    );
    // Mismatched space/domain disallowed in sign
    assert_eq!(
        DomainInvitationV1::sign(
            CeremonySecret::from_bytes([0x57; 32]),
            PROFILE,
            approver_ref,
            approver_endpoint,
            user_control_evidence(&alice),
            None,
            GrantAction::AdmitMember {
                domain: AccessDomainId::from_bytes([0x01; 32]),
                domain_genesis: gen_id,
                space: Some(space),
                role: Role::Viewer,
                include_history: false,
                audience: GrantAudience::Open { max_uses: Some(1) },
            },
            &alice.device,
        ),
        Err(RuleError::WrongScope)
    );
    // Open with max_uses: Some(0) disallowed
    assert_eq!(
        DomainInvitationV1::sign(
            CeremonySecret::from_bytes([0x58; 32]),
            PROFILE,
            approver_ref,
            approver_endpoint,
            user_control_evidence(&alice),
            None,
            GrantAction::AdmitMember {
                domain,
                domain_genesis: gen_id,
                space: Some(space),
                role: Role::Viewer,
                include_history: false,
                audience: GrantAudience::Open { max_uses: Some(0) },
            },
            &alice.device,
        ),
        Err(RuleError::InvalidChange)
    );

    let inv_hello = InvitationHello {
        grant: invitation.grant.clone(),
        issuer_controls: user_control_evidence(&alice),
        claimer_endpoint: bob.genesis.device.endpoint,
        claimer_challenge: [0x44; 32],
    };
    assert!(roundtrip(&inv_hello).len() <= InvitationHello::MAX_ENCODED_LEN);

    let inv_challenge = InvitationChallenge {
        invitation: invitation.invitation_id(),
        responder_endpoint: approver_endpoint,
        responder_challenge: [0x45; 32],
    };
    assert!(roundtrip(&inv_challenge).len() <= InvitationChallenge::ENCODED_LEN);

    let inv_transcript = InvitationTranscript {
        invitation: invitation.invitation_id(),
        responder_endpoint: approver_endpoint,
        responder_challenge: [0x45; 32],
        claimer_endpoint: bob.genesis.device.endpoint,
        claimer_challenge: [0x44; 32],
        claimer: DeviceRef {
            subject: bob.subject(),
            control: bob.genesis.id(),
        },
    };
    roundtrip(&inv_transcript);

    roundtrip(&InvitationClaimRequest {
        transcript: inv_transcript,
        claimer_controls: user_control_evidence(&bob),
        device_signature: Ed25519Signature::from_bytes([0x04; 64]),
        ticket_signature: Ed25519Signature::from_bytes([0x05; 64]),
    });
    for resp in [
        InvitationClaimResponse::Admitted {
            domain,
            domain_genesis: gen_id,
            head: gen_id,
            responder: approver_ref,
            responder_controls: user_control_evidence(&alice),
        },
        InvitationClaimResponse::PendingManagementHost {
            domain,
            domain_genesis: gen_id,
            host: alice.subject(),
            responder: approver_ref,
            responder_controls: user_control_evidence(&alice),
        },
        InvitationClaimResponse::Rejected,
    ] {
        assert!(roundtrip(&resp).len() <= InvitationClaimResponse::MAX_ENCODED_LEN);
    }

    // Management codecs + scope mismatch guards
    let user_rec = user_management_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![registration],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    roundtrip(&ManagementSubmitRequest::User(Box::new(
        user_rec.request.clone(),
    )));

    let (kernel, domain_mgr) = setup_ready(&[&alice, &bob]);
    let domain_proposal_req = SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
            term: kernel.authority(DOMAIN).unwrap().manager().unwrap().term,
            requester: approver_ref,
            nonce: IntentNonce::from_bytes([9; 32]),
            action: DomainProposal {
                change: DomainChange::SetMember {
                    user: bob.user,
                    role: Some(Role::Editor),
                },
                seal: kernel
                    .current_seal_index(&alice.caller(&kernel), DOMAIN)
                    .unwrap()
                    .commitment(),
            },
        },
        &alice.device,
    )
    .unwrap();
    roundtrip(&ManagementSubmitRequest::Domain {
        request: Box::new(domain_proposal_req.clone()),
        user_controls: user_control_evidence(&bob),
        grant_prior_history: true,
    });

    // Wrong scope in ManagementSubmitRequest::User (domain scope inside DeviceChanges request)
    let bad_user_req = SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: alice.genesis.id(),
            term: 0,
            requester: approver_ref,
            nonce: IntentNonce::from_bytes([9; 32]),
            action: DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
        },
        &alice.device,
    )
    .unwrap();
    let mut bad_mgmt = Encoder::default();
    bad_mgmt.array(3);
    protocol_types::codec::SchemaVersion.encode(&mut bad_mgmt);
    bad_mgmt.unsigned(0);
    bad_user_req.encode(&mut bad_mgmt);
    assert_eq!(
        ManagementSubmitRequest::from_canonical_bytes(&bad_mgmt.into_bytes()),
        Err(DecodeError::InvalidValue)
    );

    let dom_record = kernel
        .sign_domain_control_candidate(&alice.caller(&kernel), domain_proposal_req, &domain_mgr)
        .unwrap();
    for resp in [
        ManagementSubmitResponse::AcceptedUser(Box::new(user_rec)),
        ManagementSubmitResponse::AcceptedDomain(Box::new(dom_record)),
        ManagementSubmitResponse::StaleUser {
            head: alice.genesis.id(),
            term: 2,
        },
        ManagementSubmitResponse::StaleDomain {
            head: gen_id,
            term: 3,
        },
        ManagementSubmitResponse::NotHost {
            host: alice.subject(),
            term: 4,
        },
        ManagementSubmitResponse::Rejected,
    ] {
        roundtrip(&resp);
    }
}

#[test]
fn pairing_proof_enforces_ceremony_secret_endpoints_connection_and_device_state() {
    let alice = Actor::new(0x10);
    let bob = Actor::new(0x20);
    let mut kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
    kernel.add_identity(alice.identity()).unwrap();

    let mut entropy = Entropy(0x40);
    let secret = CeremonySecret::generate(&mut entropy).unwrap();
    let approver_ref = DeviceRef {
        subject: alice.subject(),
        control: alice.genesis.id(),
    };
    let approver_ep = alice.genesis.device.endpoint;
    let enrollee_ep = EndpointId::from_bytes([0x66; 32]);

    let offer = PairingOfferV1::sign(
        secret,
        PROFILE,
        IDENTITY_PROFILE,
        alice.user,
        approver_ref,
        approver_ep,
        &alice.device,
    )
    .unwrap();
    offer.verify_self_consistent().unwrap();

    let enrollee_key = DeviceSigningKey::generate(&mut entropy).unwrap();
    let enrollee_recv = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let registration = DeviceRegistration::sign(
        alice.user,
        enrollee_ep,
        enrollee_recv.public_key(),
        &enrollee_key,
    )
    .unwrap();

    let hello = PairingEnrolleeHello {
        ceremony: offer.ceremony,
        protocol_profile: PROFILE,
        identity_profile: IDENTITY_PROFILE,
        user: alice.user,
        approver: approver_ref,
        registration: registration.clone(),
        enrollee_challenge: [0x11; 32],
    };
    let challenge = PairingApproverChallenge {
        ceremony: offer.ceremony,
        approver_endpoint: approver_ep,
        approver_challenge: [0x22; 32],
    };

    let init_conn = AuthenticatedConnection::new(enrollee_ep, approver_ep, SessionRole::Initiator);
    let resp_conn = AuthenticatedConnection::new(approver_ep, enrollee_ep, SessionRole::Responder);

    let enrollee_proof =
        prove_pairing_enrollee(&init_conn, &offer, &hello, &challenge, &enrollee_key).unwrap();
    let approver_caller = alice.caller(&kernel);
    let (verified_reg, approver_proof) = kernel
        .verify_pairing_enrollee_proof(
            &approver_caller,
            &resp_conn,
            &offer.secret,
            PROFILE,
            challenge.approver_challenge,
            &enrollee_proof,
            &alice.device,
        )
        .unwrap();
    assert_eq!(verified_reg, registration);
    verify_pairing_approver_proof(&init_conn, &enrollee_proof.transcript, &approver_proof).unwrap();

    // Wrong CeremonySecret fails MAC check
    let wrong_secret = CeremonySecret::from_bytes([0x99; 32]);
    assert!(
        kernel
            .verify_pairing_enrollee_proof(
                &approver_caller,
                &resp_conn,
                &wrong_secret,
                PROFILE,
                challenge.approver_challenge,
                &enrollee_proof,
                &alice.device,
            )
            .is_err()
    );

    // Wrong approver signature fails verify_pairing_approver_proof
    let mut forged_approver = approver_proof.clone();
    forged_approver.approver_signature = bob
        .device
        .sign_device(
            protocol_crypto::DeviceSigningPurpose::PairingAuthentication,
            &forged_approver.transcript.to_canonical_bytes(),
        )
        .unwrap();
    assert!(
        verify_pairing_approver_proof(&init_conn, &enrollee_proof.transcript, &forged_approver)
            .is_err()
    );

    // Closed connections fail StaleGeneration
    let mut closed_init =
        AuthenticatedConnection::new(enrollee_ep, approver_ep, SessionRole::Initiator);
    closed_init.close();
    assert_eq!(
        prove_pairing_enrollee(&closed_init, &offer, &hello, &challenge, &enrollee_key),
        Err(RuleError::StaleGeneration)
    );
    let mut closed_resp =
        AuthenticatedConnection::new(approver_ep, enrollee_ep, SessionRole::Responder);
    closed_resp.close();
    assert_eq!(
        kernel.verify_pairing_enrollee_proof(
            &approver_caller,
            &closed_resp,
            &offer.secret,
            PROFILE,
            challenge.approver_challenge,
            &enrollee_proof,
            &alice.device,
        ),
        Err(RuleError::StaleGeneration)
    );

    // Wrong peer endpoint fails WrongScope
    let wrong_ep_conn = AuthenticatedConnection::new(
        approver_ep,
        EndpointId::from_bytes([0x77; 32]),
        SessionRole::Responder,
    );
    assert_eq!(
        kernel.verify_pairing_enrollee_proof(
            &approver_caller,
            &wrong_ep_conn,
            &offer.secret,
            PROFILE,
            challenge.approver_challenge,
            &enrollee_proof,
            &alice.device,
        ),
        Err(RuleError::WrongScope)
    );

    // Duplicate active device rejected as DuplicateDevice; retiring it still keeps DuplicateDevice!
    let enroll_rec = user_management_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![registration.clone()],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        2,
    );
    let enrolled_id = UserControlId::from_object_id(enroll_rec.object_id());
    kernel
        .apply_control(&ControlTransition::ObserveUser(Box::new(enroll_rec)))
        .unwrap();
    assert_eq!(
        kernel.verify_pairing_enrollee_proof(
            &approver_caller,
            &resp_conn,
            &offer.secret,
            PROFILE,
            challenge.approver_challenge,
            &enrollee_proof,
            &alice.device,
        ),
        Err(RuleError::DuplicateDevice)
    );
    let retire_rec = user_management_record_on(
        &kernel,
        &alice,
        enrolled_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![enrollee_key.device_id()]),
            next_manager: None,
        },
        3,
    );
    kernel
        .apply_control(&ControlTransition::ObserveUser(Box::new(retire_rec)))
        .unwrap();
    assert_eq!(
        kernel.verify_pairing_enrollee_proof(
            &approver_caller,
            &resp_conn,
            &offer.secret,
            PROFILE,
            challenge.approver_challenge,
            &enrollee_proof,
            &alice.device,
        ),
        Err(RuleError::DuplicateDevice)
    );

    // Retired approver rejected cleanly
    let alice2 = DeviceSigningKey::generate(&mut entropy).unwrap();
    let alice2_reg = DeviceRegistration::sign(
        alice.user,
        EndpointId::from_bytes([0x98; 32]),
        [0x97; 32],
        &alice2,
    )
    .unwrap();
    let alice2_mgr =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut entropy).unwrap();
    let retire_alice = UserRecovery::sign(
        kernel.identity(alice.user).unwrap().heads(),
        kernel
            .identity(alice.user)
            .unwrap()
            .current_control()
            .unwrap(),
        DeviceChanges {
            enroll: vec![alice2_reg],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: Some(
                Appointment::new(
                    1,
                    Subject {
                        user: alice.user,
                        device: alice2.device_id(),
                    },
                    &alice2_mgr,
                )
                .unwrap(),
            ),
        },
        IntentNonce::from_bytes([4; 32]),
        &alice.root,
    )
    .unwrap();
    kernel
        .apply_control(&ControlTransition::RecoverUser(Box::new(retire_alice)))
        .unwrap();
    assert!(
        kernel
            .verify_pairing_enrollee_proof(
                &approver_caller,
                &resp_conn,
                &offer.secret,
                PROFILE,
                challenge.approver_challenge,
                &enrollee_proof,
                &alice.device,
            )
            .is_err()
    );
}

#[test]
fn invitation_claim_and_management_scope_checks_enforce_authorization() {
    let alice = Actor::new(0x10);
    let bob = Actor::new(0x20);
    let carol = Actor::new(0x30);

    let mut entropy = Entropy(0x50);
    let secret = CeremonySecret::generate(&mut entropy).unwrap();
    let space = SpaceId::from_bytes([0x41; 32]);
    let domain = space.default_domain();
    let gen_id = DomainControlId::from_object_id(ObjectId::from_bytes([0x42; 32]));
    let alice_ref = DeviceRef {
        subject: alice.subject(),
        control: alice.genesis.id(),
    };
    let bob_ref = DeviceRef {
        subject: bob.subject(),
        control: bob.genesis.id(),
    };

    let invitation = DomainInvitationV1::sign(
        secret,
        PROFILE,
        alice_ref,
        alice.genesis.device.endpoint,
        user_control_evidence(&alice),
        None,
        GrantAction::AdmitMember {
            domain,
            domain_genesis: gen_id,
            space: Some(space),
            role: Role::Editor,
            include_history: true,
            audience: GrantAudience::Targeted(bob.user),
        },
        &alice.device,
    )
    .unwrap();
    invitation.verify(IDENTITY_PROFILE).unwrap();

    // Tampered issuer control list fails replay verification
    let mut bad_inv = DomainInvitationV1::sign(
        CeremonySecret::from_bytes(*invitation.secret.expose_secret()),
        PROFILE,
        alice_ref,
        alice.genesis.device.endpoint,
        user_control_evidence(&carol),
        None,
        GrantAction::AdmitMember {
            domain,
            domain_genesis: gen_id,
            space: Some(space),
            role: Role::Editor,
            include_history: true,
            audience: GrantAudience::Targeted(bob.user),
        },
        &alice.device,
    )
    .unwrap();
    assert!(bad_inv.verify(IDENTITY_PROFILE).is_err());
    bad_inv.grant.signature = Ed25519Signature::from_bytes([0; 64]);
    assert!(bad_inv.verify(IDENTITY_PROFILE).is_err());

    let hello = InvitationHello {
        grant: invitation.grant.clone(),
        issuer_controls: invitation.issuer_controls.clone(),
        claimer_endpoint: bob.genesis.device.endpoint,
        claimer_challenge: [0x11; 32],
    };
    let challenge = InvitationChallenge {
        invitation: invitation.invitation_id(),
        responder_endpoint: carol.genesis.device.endpoint,
        responder_challenge: [0x22; 32],
    };

    let claimer_conn = AuthenticatedConnection::new(
        bob.genesis.device.endpoint,
        carol.genesis.device.endpoint,
        SessionRole::Initiator,
    );
    let delegated_responder_conn = AuthenticatedConnection::new(
        carol.genesis.device.endpoint,
        bob.genesis.device.endpoint,
        SessionRole::Responder,
    );

    // Carol cannot prove when audience = Targeted(bob.user)
    let carol_ref = DeviceRef {
        subject: carol.subject(),
        control: carol.genesis.id(),
    };
    assert_eq!(
        prove_invitation_claim(
            &claimer_conn,
            &invitation,
            &hello,
            &challenge,
            carol_ref,
            user_control_evidence(&carol),
            &carol.device,
        ),
        Err(RuleError::WrongSubject)
    );

    let claim_req = prove_invitation_claim(
        &claimer_conn,
        &invitation,
        &hello,
        &challenge,
        bob_ref,
        user_control_evidence(&bob),
        &bob.device,
    )
    .unwrap();

    // Delegated responder (Carol, who does NOT hold invitation.secret!) verifies via SignedGrantV1.
    let (replayed_bob, verified_ref) = verify_invitation_claim(
        &delegated_responder_conn,
        &invitation.grant,
        challenge.responder_challenge,
        IDENTITY_PROFILE,
        &claim_req,
    )
    .unwrap();
    assert_eq!(replayed_bob.user(), bob.user);
    assert_eq!(verified_ref, bob_ref);

    // Mismatched targeted user grant rejected on verifier side too
    let carol_grant = DomainInvitationV1::sign(
        CeremonySecret::from_bytes(*invitation.secret.expose_secret()),
        PROFILE,
        alice_ref,
        alice.genesis.device.endpoint,
        user_control_evidence(&alice),
        None,
        GrantAction::AdmitMember {
            domain,
            domain_genesis: gen_id,
            space: Some(space),
            role: Role::Editor,
            include_history: true,
            audience: GrantAudience::Targeted(carol.user),
        },
        &alice.device,
    )
    .unwrap();
    assert_eq!(
        verify_invitation_claim(
            &delegated_responder_conn,
            &carol_grant.grant,
            challenge.responder_challenge,
            IDENTITY_PROFILE,
            &claim_req,
        )
        .err(),
        Some(RuleError::WrongSubject)
    );

    // Wrong endpoint connection fails WrongScope
    let wrong_inv_conn = AuthenticatedConnection::new(
        carol.genesis.device.endpoint,
        alice.genesis.device.endpoint,
        SessionRole::Responder,
    );
    assert_eq!(
        verify_invitation_claim(
            &wrong_inv_conn,
            &invitation.grant,
            challenge.responder_challenge,
            IDENTITY_PROFILE,
            &claim_req,
        )
        .err(),
        Some(RuleError::WrongScope)
    );

    // Check replica management scope: same-user User scope allowed, cross-user User scope refused
    let (kernel, domain_mgr) = setup_ready(&[&alice, &bob]);
    let (ab_conn, ab_session) = device_session(&kernel, &alice, &bob, &mut entropy).unwrap();
    assert_eq!(
        kernel.check_replica_management_scope(
            &ab_session,
            &ab_conn,
            ControlScope::User(alice.user)
        ),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.check_replica_management_scope(&ab_session, &ab_conn, ControlScope::Domain(DOMAIN)),
        Err(RuleError::NotAuthorized)
    );

    // Admit Bob to DOMAIN and verify Domain management scope succeeds while non-member still fails
    let mut k2 = Kernel::new(&mut Entropy(0xf0)).unwrap();
    k2.add_identity(alice.identity()).unwrap();
    k2.add_identity(bob.identity()).unwrap();
    k2.add_identity(carol.identity()).unwrap();
    let d_gen = DomainGenesis::sign(
        DOMAIN,
        alice.reference(&k2),
        Appointment::new(0, alice.subject(), &domain_mgr).unwrap(),
        alice.reference(&k2),
        DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &alice.device,
    )
    .unwrap();
    k2.create_domain(&alice.caller(&k2), &d_gen).unwrap();
    let alice2 = DeviceSigningKey::generate(&mut entropy).unwrap();
    let alice2_reg = DeviceRegistration::sign(
        alice.user,
        EndpointId::from_bytes([0xaa; 32]),
        [0xab; 32],
        &alice2,
    )
    .unwrap();
    let rec = user_management_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![alice2_reg.clone()],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        7,
    );
    k2.apply_control(&ControlTransition::ObserveUser(Box::new(rec)))
        .unwrap();

    // Same-user session across Alice devices allows ControlScope::User(alice.user)
    let a1_caller = k2.authenticate(alice.subject(), &alice.device).unwrap();
    let a2_subject = Subject {
        user: alice.user,
        device: alice2.device_id(),
    };
    let a2_caller = k2.authenticate(a2_subject, &alice2).unwrap();
    let c1 = AuthenticatedConnection::new(
        alice.genesis.device.endpoint,
        alice2_reg.endpoint,
        SessionRole::Initiator,
    );
    let c2 = AuthenticatedConnection::new(
        alice2_reg.endpoint,
        alice.genesis.device.endpoint,
        SessionRole::Responder,
    );
    let s1 = k2
        .begin_device_session(&a1_caller, &c1, PROFILE, a2_caller.subject(), &mut entropy)
        .unwrap();
    let s2 = k2
        .begin_device_session(&a2_caller, &c2, PROFILE, a1_caller.subject(), &mut entropy)
        .unwrap();
    let h1 = s1.hello().clone();
    let p1 = k2
        .prove_device_session(s1, s2.hello(), &alice.device)
        .unwrap();
    let p2 = k2.prove_device_session(s2, &h1, &alice2).unwrap();
    let same_user_session = k2.finish_device_session(p1, p2.proof()).unwrap();
    assert_eq!(
        k2.check_replica_management_scope(&same_user_session, &c1, ControlScope::User(alice.user)),
        Ok(a2_caller.subject())
    );
    // Domain-member check on DOMAIN: Bob not yet admitted in k2 (pending FinishDomain),
    // wait: d_gen on k2 makes Alice an admitted member, Bob not admitted -> NotAuthorized for Bob
    // while same-user session checks Alice is admitted in DOMAIN!
    assert_eq!(
        k2.check_replica_management_scope(&same_user_session, &c1, ControlScope::Domain(DOMAIN)),
        Ok(a2_caller.subject())
    );
}
