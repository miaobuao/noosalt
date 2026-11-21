use protocol_crypto::{CeremonySecret, DeviceSigner, DomainIndexKey};
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::*;

use super::support::*;

fn make_grant(
    kernel: &Kernel,
    issuer: &Actor,
    seed: u8,
    role: Role,
    include_history: bool,
    audience: GrantAudience,
) -> SignedGrantV1 {
    let secret = CeremonySecret::from_bytes([seed; 32]);
    let genesis_id = kernel
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .genesis;
    SignedGrantV1::sign(
        secret.invitation_id(),
        PROFILE,
        issuer.reference(kernel),
        secret.ticket_public_key(),
        None,
        GrantAction::AdmitMember {
            domain: DOMAIN,
            domain_genesis: genesis_id,
            space: None,
            role,
            include_history,
            audience,
        },
        &issuer.device,
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn admit_member_with_phase_access_grant_preserves_phase_and_discloses_current_phase() {
    let alice = Actor::new(1);
    let bob = Actor::new(2);
    let carol = Actor::new(3);
    let (mut kernel, manager) = setup_ready(&[&alice, &bob, &carol]);

    let initial_phase = kernel.authority(DOMAIN).unwrap().qualified_phase().unwrap();
    let alice_secret_before = phase_secret(&kernel, &alice);

    // Alice writes a file BEFORE Bob joins in the active phase.
    let f1 = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&f1).unwrap();

    // Alice admits Bob with include_history=true and O(1) PhaseAccessGrant (zero phase rotation).
    let index = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let pg = kernel
        .prepare_phase_access_grant(
            &alice.caller(&kernel),
            DOMAIN,
            bob.user,
            IntentNonce::from_bytes([10; 32]),
            &alice_secret_before,
            &index,
            &mut Entropy(10),
        )
        .unwrap();
    let grant = make_grant(
        &kernel,
        &alice,
        11,
        Role::Editor,
        true,
        GrantAudience::Targeted(bob.user),
    );
    let rec = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(grant.clone()),
            user: bob.user,
            phase_grant: Some(Box::new(pg)),
        },
        vec![f1.id()],
        12,
    );
    let ctrl_id = kernel.observe_domain(DOMAIN, &rec).unwrap();

    // Before seal settlement, Bob can already inspect PhaseMaterialEvidence for FirstMaterialPass
    // but cannot read domain secrets or publish files yet.
    assert!(
        kernel
            .phase_material_evidence(&bob.caller(&kernel), DOMAIN)
            .is_ok()
    );
    assert!(
        kernel
            .open_current_phase_secret(&bob.caller(&kernel), DOMAIN, &bob.receiving)
            .is_err()
    );
    assert!(
        !kernel
            .authority(DOMAIN)
            .unwrap()
            .current_phase_includes_user_control(bob.user, bob.reference(&kernel).control)
    );

    // Settle the control seal: phase MUST NOT change, Alice stays on exact same PhaseSecret.
    let seal = seal_facts(&[&f1]);
    kernel.finish_domain(DOMAIN, ctrl_id, &seal).unwrap();

    assert_eq!(
        kernel.authority(DOMAIN).unwrap().qualified_phase().unwrap(),
        initial_phase
    );
    assert_eq!(
        phase_secret(&kernel, &alice).expose_secret(),
        alice_secret_before.expose_secret()
    );
    assert!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .current_phase_includes_user_control(bob.user, bob.reference(&kernel).control)
    );
    assert!(
        !kernel
            .authority(DOMAIN)
            .unwrap()
            .current_phase_excludes_user(bob.user)
    );
    assert_eq!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .grant_use_count(grant.grant_id)
            .unwrap(),
        1
    );

    // Bob decrypts both PhaseSecret and DomainIndexKey via O(1) PhaseAccessGrant.
    let bob_secret = phase_secret(&kernel, &bob);
    assert_eq!(
        bob_secret.expose_secret(),
        alice_secret_before.expose_secret()
    );
    let bob_idx_handle = kernel
        .open_domain_index_handle(&bob.caller(&kernel), DOMAIN)
        .unwrap();
    let bob_idx = kernel
        .decrypt_domain_index_key(&bob_idx_handle, &bob.receiving)
        .unwrap();
    assert_eq!(bob_idx.expose_secret(), index.expose_secret());

    // Bob can read pre-admission current-phase file f1 AND write new file f2 on the SAME phase.
    let target = ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    };
    let reader = kernel
        .open_file_read(
            &bob.caller(&kernel),
            FileReadRequest {
                target,
                version: f1.id(),
                proofs: &[],
            },
        )
        .unwrap();
    assert_eq!(kernel.read_file_version_facts(&reader).unwrap(), [&f1]);
    drop(reader);

    let f2 = file(&kernel, &bob, vec![f1.id()], 2);
    kernel.retain_history_candidate(&f2).unwrap();

    // KeyPublication works for both Alice and Bob without any RotateSecret.
    let pub_bob = kernel
        .open_key_publication(&bob.caller(&kernel), DOMAIN)
        .unwrap();
    assert!(kernel.key_envelope(&pub_bob, alice.subject()).is_ok());
    assert!(kernel.key_envelope(&pub_bob, bob.subject()).is_ok());
    assert!(kernel.index_key_envelope(&pub_bob, bob.subject()).is_ok());

    // Cannot replay the same targeted grant for Carol or even re-admit Bob.
    let bad_replay = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(grant),
            user: carol.user,
            phase_grant: None,
        },
        vec![f2.id()],
        13,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &bad_replay),
        Err(RuleError::WrongSubject)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn include_history_false_rejects_phase_grant_and_forces_phase_increment() {
    let alice = Actor::new(1);
    let bob = Actor::new(2);
    let (mut kernel, manager) = setup_ready(&[&alice, &bob]);

    let initial_phase = kernel.authority(DOMAIN).unwrap().qualified_phase().unwrap();
    let alice_secret = phase_secret(&kernel, &alice);
    let index = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let pg = kernel
        .prepare_phase_access_grant(
            &alice.caller(&kernel),
            DOMAIN,
            bob.user,
            IntentNonce::from_bytes([20; 32]),
            &alice_secret,
            &index,
            &mut Entropy(20),
        )
        .unwrap();
    let grant = make_grant(
        &kernel,
        &alice,
        21,
        Role::Editor,
        false,
        GrantAudience::Targeted(bob.user),
    );
    let forged = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(grant.clone()),
            user: bob.user,
            phase_grant: Some(Box::new(pg)),
        },
        vec![],
        22,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &forged),
        Err(RuleError::InvalidChange)
    );

    let honest = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(grant),
            user: bob.user,
            phase_grant: None,
        },
        vec![],
        23,
    );
    apply_domain(&mut kernel, &honest);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().qualified_phase().unwrap(),
        initial_phase + 1
    );
    assert!(
        kernel
            .open_current_phase_secret(&bob.caller(&kernel), DOMAIN, &bob.receiving)
            .is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn open_grant_max_uses_revocation_cascading_issuer_invalidation_and_recovery() {
    let alice = Actor::new(1);
    let mgr = Actor::new(2);
    let bob = Actor::new(3);
    let carol = Actor::new(4);
    let dave = Actor::new(5);
    let (mut kernel, manager) = setup_ready(&[&alice, &mgr, &bob, &carol, &dave]);

    // Promote `mgr` to Manager capable of editors & viewers.
    let promote_mgr = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: mgr.user,
            role: Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
        },
        vec![],
        30,
    );
    apply_domain(&mut kernel, &promote_mgr);
    make_ready(&mut kernel, &alice, &manager, vec![]);

    // `mgr` issues an Open grant with max_uses = 2.
    let open_grant = make_grant(
        &kernel,
        &mgr,
        31,
        Role::Viewer,
        true,
        GrantAudience::Open { max_uses: Some(2) },
    );

    // Bob is admitted (1/2) via O(1) PhaseAccessGrant.
    let s = phase_secret(&kernel, &alice);
    let idx = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let pg_bob = kernel
        .prepare_phase_access_grant(
            &alice.caller(&kernel),
            DOMAIN,
            bob.user,
            IntentNonce::from_bytes([32; 32]),
            &s,
            &idx,
            &mut Entropy(32),
        )
        .unwrap();
    let admit_bob = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(open_grant.clone()),
            user: bob.user,
            phase_grant: Some(Box::new(pg_bob)),
        },
        vec![],
        33,
    );
    apply_domain(&mut kernel, &admit_bob);
    assert_eq!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .grant_use_count(open_grant.grant_id)
            .unwrap(),
        1
    );

    // Carol is admitted (2/2) using the same Open grant.
    let pg_carol = kernel
        .prepare_phase_access_grant(
            &alice.caller(&kernel),
            DOMAIN,
            carol.user,
            IntentNonce::from_bytes([34; 32]),
            &s,
            &idx,
            &mut Entropy(34),
        )
        .unwrap();
    let admit_carol = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(open_grant.clone()),
            user: carol.user,
            phase_grant: Some(Box::new(pg_carol)),
        },
        vec![],
        35,
    );
    apply_domain(&mut kernel, &admit_carol);
    assert_eq!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .grant_use_count(open_grant.grant_id)
            .unwrap(),
        2
    );

    // Dave (3rd user) is rejected because max_uses = 2 is exhausted.
    let admit_dave = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(open_grant.clone()),
            user: dave.user,
            phase_grant: None,
        },
        vec![],
        36,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &admit_dave),
        Err(RuleError::InvalidChange)
    );

    // Revoke another grant from `mgr`, and also issue an unrevoked grant from `mgr`.
    let grant_to_revoke = make_grant(
        &kernel,
        &mgr,
        37,
        Role::Viewer,
        false,
        GrantAudience::Open { max_uses: None },
    );
    let revoke = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::RevokeGrant {
            grant_id: grant_to_revoke.grant_id,
        },
        vec![],
        38,
    );
    apply_domain(&mut kernel, &revoke);
    assert!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .is_grant_revoked(grant_to_revoke.grant_id)
            .unwrap()
    );
    // Double revoke fails InvalidChange, using revoked grant fails NotAuthorized.
    let revoke_again = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::RevokeGrant {
            grant_id: grant_to_revoke.grant_id,
        },
        vec![],
        39,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &revoke_again),
        Err(RuleError::InvalidChange)
    );
    let use_revoked = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(grant_to_revoke.clone()),
            user: dave.user,
            phase_grant: None,
        },
        vec![],
        40,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &use_revoked),
        Err(RuleError::NotAuthorized)
    );

    // DomainRecovery monotonically preserves grant_uses and revoked_grants!
    let rec_mgr = protocol_crypto::ManagementSigningKey::generate(
        ControlScope::Domain(DOMAIN),
        &mut Entropy(41),
    )
    .unwrap();
    let head_before_rec = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let rec_ctrl = recovery(&kernel, &alice, head_before_rec, &rec_mgr, 42);
    kernel
        .apply_control(&ControlTransition::RecoverDomain(Box::new(rec_ctrl)))
        .unwrap();
    assert_eq!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .grant_use_count(open_grant.grant_id)
            .unwrap(),
        2
    );
    assert!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .is_grant_revoked(grant_to_revoke.grant_id)
            .unwrap()
    );

    // Cascading invalidation: demoting `mgr` to Viewer invalidates `mgr`'s unrevoked open grants.
    let live_mgr_grant = make_grant(
        &kernel,
        &mgr,
        43,
        Role::Viewer,
        false,
        GrantAudience::Open { max_uses: None },
    );
    let demote_mgr = domain_record(
        &kernel,
        &alice,
        &alice,
        &rec_mgr,
        DomainChange::SetMember {
            user: mgr.user,
            role: Some(Role::Viewer),
        },
        vec![],
        44,
    );
    apply_domain(&mut kernel, &demote_mgr);
    let use_demoted_grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &rec_mgr,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(live_mgr_grant),
            user: dave.user,
            phase_grant: None,
        },
        vec![],
        45,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &use_demoted_grant),
        Err(RuleError::NotAuthorized)
    );

    // Issuer device retirement check: an Editor grant signed by a retired Alice device is rejected
    // by DomainControl preparation/observe once retired on Alice's identity chain.
    let mut k2 = Kernel::new(&mut Entropy(0xf1)).unwrap();
    let a2 = Actor::new(10);
    let e2 = Actor::new(11);
    let d2 = protocol_crypto::DeviceSigningKey::generate(&mut Entropy(12)).unwrap();
    k2.add_identity(a2.identity()).unwrap();
    k2.add_identity(e2.identity()).unwrap();
    let reg2 = registration(a2.user, &d2, 13);
    let enroll_d2 = user_record(
        &a2,
        a2.genesis.id(),
        DeviceChanges {
            enroll: vec![reg2.clone()],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        14,
    );
    k2.observe_user(&enroll_d2).unwrap();
    let d2_ref = DeviceRef {
        subject: Subject {
            user: a2.user,
            device: d2.device_id(),
        },
        control: UserControlId::from_object_id(enroll_d2.object_id()),
    };
    let domain_mgr2 = protocol_crypto::ManagementSigningKey::generate(
        ControlScope::Domain(DOMAIN),
        &mut Entropy(15),
    )
    .unwrap();
    let gen2 = DomainGenesis::sign(
        DOMAIN,
        a2.reference(&k2),
        Appointment::new(0, a2.subject(), &domain_mgr2).unwrap(),
        a2.reference(&k2),
        DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([16; 32]),
        &a2.device,
    )
    .unwrap();
    k2.create_domain(&a2.caller(&k2), &gen2).unwrap();
    let sec2 = CeremonySecret::from_bytes([55; 32]);
    let retired_dev_grant = SignedGrantV1::sign(
        sec2.invitation_id(),
        PROFILE,
        d2_ref,
        sec2.ticket_public_key(),
        None,
        GrantAction::AdmitMember {
            domain: DOMAIN,
            domain_genesis: gen2.id(),
            space: None,
            role: Role::Editor,
            include_history: false,
            audience: GrantAudience::Targeted(e2.user),
        },
        &d2,
    )
    .unwrap();
    let retire_d2 = user_record(
        &a2,
        UserControlId::from_object_id(enroll_d2.object_id()),
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![d2.device_id()]),
            next_manager: None,
        },
        17,
    );
    k2.observe_user(&retire_d2).unwrap();
    let rec_retired_grant = domain_record(
        &k2,
        &a2,
        &a2,
        &domain_mgr2,
        DomainChange::AdmitMemberWithGrant {
            grant: Box::new(retired_dev_grant),
            user: e2.user,
            phase_grant: None,
        },
        vec![],
        18,
    );
    // Live ManagementHost issuance MUST reject a grant signed by a retired device.
    assert_eq!(
        k2.sign_domain_control_candidate(
            &a2.caller(&k2),
            rec_retired_grant.request.clone(),
            &domain_mgr2
        )
        .err(),
        Some(RuleError::DeviceRetired)
    );
    // Historical records validly signed prior to retirement remain replayable at historical device cuts.
    assert!(k2.observe_domain(DOMAIN, &rec_retired_grant).is_ok());
}
