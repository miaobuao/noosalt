use protocol_crypto::{DeviceSigner, DeviceSigningKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, DomainRecovery, Role};
use replica_kernel::identity::{DeviceChanges, Identity, UserGenesis, UserRecovery};
use replica_kernel::*;

use super::support::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn registration_binds_user_device_endpoint_receiver_and_appointment() {
    let alice = Actor::new(10);
    for field in 0..4 {
        let mut device = alice.genesis.device.clone();
        match field {
            0 => device.subject.user = UserId::from_bytes([9; 32]),
            1 => device.subject.device = DeviceId::from_bytes([9; 32]),
            2 => device.endpoint = EndpointId::from_bytes([9; 32]),
            _ => device.receiving_public_key = [9; 32],
        }
        let changed = UserGenesis::sign(
            IDENTITY_PROFILE,
            device,
            alice.genesis.manager.clone(),
            alice.genesis.recovery_public_key,
            &alice.root,
        )
        .unwrap();
        assert!(Identity::initialize(&changed, alice.user, IDENTITY_PROFILE).is_err());
    }
    let mut manager = alice.genesis.manager.clone();
    manager.term = 1;
    let changed = UserGenesis::sign(
        IDENTITY_PROFILE,
        alice.genesis.device.clone(),
        manager,
        alice.genesis.recovery_public_key,
        &alice.root,
    )
    .unwrap();
    assert!(matches!(
        Identity::initialize(&changed, alice.user, IDENTITY_PROFILE),
        Err(RuleError::WrongTerm)
    ));
    assert!(matches!(
        Identity::initialize(
            &alice.genesis,
            alice.user,
            IdentityProfileId::from_bytes([9; 32])
        ),
        Err(RuleError::WrongScope)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pairing_uses_daily_management_and_host_retirement_requires_handoff() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, domain_manager) = setup_ready(&[&alice, &bob]);
    let second = DeviceSigningKey::generate(&mut Entropy(70)).unwrap();
    let next_manager =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut Entropy(71)).unwrap();
    let second_subject = Subject {
        user: alice.user,
        device: second.device_id(),
    };
    let old = alice.genesis.id();
    let retire_without_handoff = user_record(
        &alice,
        old,
        DeviceChanges {
            enroll: vec![registration(alice.user, &second, 72)],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: None,
        },
        1,
    );
    assert_eq!(
        kernel.observe_user(&retire_without_handoff),
        Err(RuleError::ManagementHostUnavailable)
    );
    let record = user_record(
        &alice,
        old,
        DeviceChanges {
            enroll: vec![registration(alice.user, &second, 72)],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: Some(Appointment::new(1, second_subject, &next_manager).unwrap()),
        },
        2,
    );
    let id = kernel.observe_user(&record).unwrap();
    assert_eq!(kernel.observe_user(&record), Ok(id));
    assert!(
        kernel
            .identity(alice.user)
            .unwrap()
            .historical_device(DeviceRef {
                subject: alice.subject(),
                control: old
            })
            .is_ok()
    );
    assert!(matches!(
        kernel
            .identity(alice.user)
            .unwrap()
            .current_device(alice.subject().device),
        Err(RuleError::DeviceRetired)
    ));
    let second_ref = DeviceRef {
        subject: second_subject,
        control: id,
    };
    let second_caller = kernel.authenticate(second_subject, &second).unwrap();
    assert_eq!(second_caller.subject(), second_subject);

    let request = Request {
        scope: ControlScope::Domain(DOMAIN),
        predecessor: kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
        term: 0,
        requester: second_ref,
        nonce: IntentNonce::from_bytes([3; 32]),
        action: DomainProposal {
            change: DomainChange::SetMember {
                user: bob.user,
                role: Some(Role::Viewer),
            },
            seal: protocol_types::seal::HistorySeal::empty(DOMAIN),
        },
    };
    let old_host_record = ControlRecord::sign(
        SignedRequest::sign(request, &second).unwrap(),
        DeviceRef {
            subject: alice.subject(),
            control: old,
        },
        &domain_manager,
    )
    .unwrap();
    assert_eq!(
        kernel.observe_domain(DOMAIN, &old_host_record),
        Err(RuleError::ManagementHostUnavailable)
    );

    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(74)).unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    let recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.user,
            parents: authority.heads(),
            selected: authority.current_control().unwrap(),
            manager: Appointment::new(1, second_subject, &fresh).unwrap(),
            host: second_ref,
            nonce: IntentNonce::from_bytes([4; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    kernel.recover_domain(&recovery).unwrap();
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().manager().unwrap().host,
        second_subject
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_equivocation_is_not_resolved_by_arrival_order_or_maximum_term() {
    let alice = Actor::new(10);
    let mut records = Vec::new();
    for seed in [70, 80] {
        let device = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(alice.user), &mut Entropy(seed + 1))
                .unwrap();
        let changes = DeviceChanges {
            enroll: vec![registration(alice.user, &device, seed + 2)],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: Some(
                Appointment::new(
                    1,
                    Subject {
                        user: alice.user,
                        device: device.device_id(),
                    },
                    &manager,
                )
                .unwrap(),
            ),
        };
        records.push(
            UserRecovery::sign(
                CanonicalSet::new(vec![alice.genesis.id()]),
                alice.genesis.id(),
                changes,
                IntentNonce::from_bytes([seed; 32]),
                &alice.root,
            )
            .unwrap(),
        );
    }
    for order in [[0, 1], [1, 0]] {
        let (mut kernel, _) = setup(&[&alice]);
        for index in order {
            kernel.recover_user(&records[index]).unwrap();
        }
        let identity = kernel.identity(alice.user).unwrap();
        assert_eq!(identity.status(), ControlStatus::Fork);
        assert!(matches!(
            identity.current_control(),
            Err(RuleError::ControlFork)
        ));
        assert!(
            identity
                .historical_device(DeviceRef {
                    subject: alice.subject(),
                    control: alice.genesis.id()
                })
                .is_ok()
        );
        assert!(matches!(
            kernel.authenticate(alice.subject(), &alice.device),
            Err(RuleError::DeviceRetired)
        ));
        let third = DeviceSigningKey::generate(&mut Entropy(90)).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::User(alice.user), &mut Entropy(91))
                .unwrap();
        let recovery = UserRecovery::sign(
            identity.heads(),
            records[0].id(),
            DeviceChanges {
                enroll: vec![registration(alice.user, &third, 92)],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(
                    Appointment::new(
                        2,
                        Subject {
                            user: alice.user,
                            device: third.device_id(),
                        },
                        &manager,
                    )
                    .unwrap(),
                ),
            },
            IntentNonce::from_bytes([93; 32]),
            &alice.root,
        )
        .unwrap();
        kernel.recover_user(&recovery).unwrap();
        assert_eq!(
            kernel.identity(alice.user).unwrap().status(),
            ControlStatus::Ready
        );
        assert!(matches!(
            kernel.authenticate(alice.subject(), &alice.device),
            Err(RuleError::DeviceRetired)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn new_device_can_review_old_work_but_user_recovery_does_not_restore_membership() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, domain_manager) = setup_ready(&[&alice, &bob]);
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &domain_manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &grant);
    make_ready(&mut kernel, &alice, &domain_manager, vec![]);
    let old_caller = bob.caller(&kernel);
    let old_caller_work = kernel.open_local_work(&old_caller).unwrap();
    let old_ref = bob.reference(&kernel);
    let init = file(&kernel, &bob, vec![], 1);
    kernel.retain_history_candidate(&init).unwrap();
    let offline = file(&kernel, &bob, vec![init.id()], 2);
    kernel.preserve_work(&old_caller_work, &offline).unwrap();
    let next_device = DeviceSigningKey::generate(&mut Entropy(70)).unwrap();
    let next_manager =
        ManagementSigningKey::generate(ControlScope::User(bob.user), &mut Entropy(71)).unwrap();
    let subject = Subject {
        user: bob.user,
        device: next_device.device_id(),
    };
    let recovery = UserRecovery::sign(
        CanonicalSet::new(vec![bob.genesis.id()]),
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(bob.user, &next_device, 72)],
            retire: CanonicalSet::new(vec![bob.subject().device]),
            next_manager: Some(Appointment::new(1, subject, &next_manager).unwrap()),
        },
        IntentNonce::from_bytes([3; 32]),
        &bob.root,
    )
    .unwrap();
    let recovered = kernel.recover_user(&recovery).unwrap();
    assert_eq!(
        kernel.identity(bob.user).unwrap().recovery_public_key(),
        bob.genesis.recovery_public_key
    );
    let caller = kernel.authenticate(subject, &next_device).unwrap();
    let caller_work = kernel.open_local_work(&caller).unwrap();
    assert_eq!(kernel.work(&caller_work, offline.id()).unwrap(), &offline);
    assert_eq!(
        kernel.work_disposition(&caller_work, offline.id()),
        Ok(WorkDisposition::NeedsRepublication)
    );
    assert!(
        kernel
            .identity(bob.user)
            .unwrap()
            .historical_device(old_ref)
            .is_ok()
    );
    assert_eq!(kernel.retain_history_candidate(&init), Ok(init.id()));

    let remove_seal = seal_index(&kernel, DOMAIN, vec![init.id()]);
    let remove = domain_record(
        &kernel,
        &alice,
        &alice,
        &domain_manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        vec![init.id()],
        4,
    );
    apply_sealed_domain(&mut kernel, &remove, &remove_seal);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(bob.user),
        Err(RuleError::NotAuthorized)
    );
    let mut attempted = offline.body().clone();
    attempted.author = DeviceRef {
        subject,
        control: recovered,
    };
    attempted.policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    make_ready(&mut kernel, &alice, &domain_manager, vec![]);
    attempted.policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let attempted = seal_fact(&kernel, &alice, attempted, &next_device);
    assert!(matches!(
        kernel.prepare_admission(&caller, &attempted),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(
        kernel.work_disposition(&caller_work, offline.id()),
        Ok(WorkDisposition::LocalOnly)
    );
    assert_eq!(kernel.work(&caller_work, offline.id()).unwrap(), &offline);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_seal_can_finish_after_host_retirement_without_restoring_its_authority() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, domain_manager) = setup_ready(&[&alice, &bob]);
    let old_caller = alice.caller(&kernel);
    let old_caller_work = kernel.open_local_work(&old_caller).unwrap();
    let init = file(&kernel, &alice, vec![], 1);
    kernel.preserve_work(&old_caller_work, &init).unwrap();
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &domain_manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![init.id()],
        1,
    );
    let pending = kernel.observe_domain(DOMAIN, &grant).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, pending, &seal_facts(&[&init])),
        Err(RuleError::MissingFact(init.id()))
    );
    let device = DeviceSigningKey::generate(&mut Entropy(70)).unwrap();
    let user_key =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut Entropy(71)).unwrap();
    let subject = Subject {
        user: alice.user,
        device: device.device_id(),
    };
    let user_recovery = UserRecovery::sign(
        CanonicalSet::new(vec![alice.genesis.id()]),
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(alice.user, &device, 72)],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: Some(Appointment::new(1, subject, &user_key).unwrap()),
        },
        IntentNonce::from_bytes([2; 32]),
        &alice.root,
    )
    .unwrap();
    let user_control = kernel.recover_user(&user_recovery).unwrap();
    let caller = kernel.authenticate(subject, &device).unwrap();
    let caller_work = kernel.open_local_work(&caller).unwrap();
    assert_eq!(
        kernel.work_disposition(&caller_work, init.id()),
        Ok(WorkDisposition::WaitingControl)
    );
    kernel.retain_history_candidate(&init).unwrap();
    kernel
        .finish_domain(DOMAIN, pending, &seal_facts(&[&init]))
        .unwrap();
    assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(init.id()));
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(bob.user),
        Err(RuleError::ManagementHostUnavailable)
    );

    let domain_key =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(73)).unwrap();
    let recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.user,
            parents: CanonicalSet::new(vec![pending]),
            selected: pending,
            manager: Appointment::new(1, subject, &domain_key).unwrap(),
            host: DeviceRef {
                subject,
                control: user_control,
            },
            nonce: IntentNonce::from_bytes([3; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    kernel.recover_domain(&recovery).unwrap();
    assert_eq!(kernel.authority(DOMAIN).unwrap().can_read(bob.user), Ok(()));
    assert_eq!(
        kernel.work_disposition(&caller_work, init.id()),
        Ok(WorkDisposition::Confirmed)
    );
    assert_eq!(kernel.work(&caller_work, init.id()).unwrap(), &init);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn endpoint_reverse_index_tracks_active_retired_recovered_and_duplicate_devices() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup_ready(&[&alice, &bob]);

    // Active device lookup succeeds; unknown endpoint fails with NotAuthorized.
    assert_eq!(
        kernel.subject_for_endpoint(alice.genesis.device.endpoint),
        Ok(alice.subject())
    );
    assert_eq!(
        kernel.subject_for_endpoint(bob.genesis.device.endpoint),
        Ok(bob.subject())
    );
    assert_eq!(
        kernel.subject_for_endpoint(EndpointId::from_bytes([0xff; 32])),
        Err(RuleError::NotAuthorized)
    );

    // Enrolling a second device for Alice and retiring the first updates the index.
    let alice_second = DeviceSigningKey::generate(&mut Entropy(80)).unwrap();
    let alice_second_subject = Subject {
        user: alice.user,
        device: alice_second.device_id(),
    };
    let alice_second_reg = registration(alice.user, &alice_second, 81);
    let alice_second_endpoint = alice_second_reg.endpoint;
    let alice_next_mgr =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut Entropy(82)).unwrap();
    let handoff = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![alice_second_reg],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: Some(Appointment::new(1, alice_second_subject, &alice_next_mgr).unwrap()),
        },
        11,
    );
    let alice_head = kernel.observe_user(&handoff).unwrap();
    assert_eq!(
        kernel.subject_for_endpoint(alice.genesis.device.endpoint),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.subject_for_endpoint(alice_second_endpoint),
        Ok(alice_second_subject)
    );

    // DuplicateDevice when two active subjects register the same EndpointId (Bob registers
    // a new device sharing Alice's active endpoint).
    let bob_dup = DeviceSigningKey::generate(&mut Entropy(83)).unwrap();
    let bob_dup_reg = replica_kernel::identity::DeviceRegistration::sign(
        bob.user,
        alice_second_endpoint,
        [84; 32],
        &bob_dup,
    )
    .unwrap();
    let bob_enroll = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![bob_dup_reg],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        12,
    );
    let bob_head = kernel.observe_user(&bob_enroll).unwrap();
    assert_eq!(
        kernel.subject_for_endpoint(alice_second_endpoint),
        Err(RuleError::DuplicateDevice)
    );

    // Retiring Bob's colliding device resolves the DuplicateDevice ambiguity.
    let bob_retire = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(bob.user),
                predecessor: bob_head,
                term: 0,
                requester: DeviceRef {
                    subject: bob.subject(),
                    control: bob_head,
                },
                nonce: IntentNonce::from_bytes([13; 32]),
                action: DeviceChanges {
                    enroll: vec![],
                    retire: CanonicalSet::new(vec![bob_dup.device_id()]),
                    next_manager: None,
                },
            },
            &bob.device,
        )
        .unwrap(),
        DeviceRef {
            subject: bob.subject(),
            control: bob_head,
        },
        &bob.manager,
    )
    .unwrap();
    kernel.observe_user(&bob_retire).unwrap();
    assert_eq!(
        kernel.subject_for_endpoint(alice_second_endpoint),
        Ok(alice_second_subject)
    );

    // Identity recovery refreshes the endpoint index (retires alice_second, enrolls alice_third).
    let alice_third = DeviceSigningKey::generate(&mut Entropy(85)).unwrap();
    let alice_third_subject = Subject {
        user: alice.user,
        device: alice_third.device_id(),
    };
    let alice_third_reg = registration(alice.user, &alice_third, 86);
    let alice_third_endpoint = alice_third_reg.endpoint;
    let alice_rec_mgr =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut Entropy(87)).unwrap();
    let recovery = UserRecovery::sign(
        CanonicalSet::new(vec![alice_head]),
        alice_head,
        DeviceChanges {
            enroll: vec![alice_third_reg],
            retire: CanonicalSet::new(vec![alice_second.device_id()]),
            next_manager: Some(Appointment::new(2, alice_third_subject, &alice_rec_mgr).unwrap()),
        },
        IntentNonce::from_bytes([14; 32]),
        &alice.root,
    )
    .unwrap();
    kernel.recover_user(&recovery).unwrap();
    assert_eq!(
        kernel.subject_for_endpoint(alice_second_endpoint),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.subject_for_endpoint(alice_third_endpoint),
        Ok(alice_third_subject)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authority_non_cloning_member_accessors_match_member_roles() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut kernel, domain_manager) = setup_ready(&[&alice, &bob, &carol]);

    let auth = kernel.authority(DOMAIN).unwrap();
    assert_eq!(
        auth.member_count().unwrap(),
        auth.member_roles().unwrap().len()
    );
    assert_eq!(auth.member_count().unwrap(), 1);
    assert_eq!(auth.member_role(alice.user).unwrap(), Some(Role::Owner));
    assert_eq!(auth.member_role(bob.user).unwrap(), None);

    // Add Bob as Editor: before finish_domain, Bob is unadmitted so member_count / member_role
    // exclude him just like member_roles().
    let add_bob = domain_record(
        &kernel,
        &alice,
        &alice,
        &domain_manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        21,
    );
    let pending_control = kernel.observe_domain(DOMAIN, &add_bob).unwrap();
    let auth = kernel.authority(DOMAIN).unwrap();
    let pending_roles = auth.member_roles().unwrap();
    assert_eq!(auth.member_count().unwrap(), pending_roles.len());
    assert_eq!(auth.member_count().unwrap(), 1);
    assert_eq!(auth.member_role(bob.user).unwrap(), None);

    // After finish_domain admits Bob, member_count / member_role reflect him.
    kernel
        .finish_domain(
            DOMAIN,
            pending_control,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let auth = kernel.authority(DOMAIN).unwrap();
    let roles = auth.member_roles().unwrap();
    assert_eq!(auth.member_count().unwrap(), roles.len());
    assert_eq!(auth.member_count().unwrap(), 2);
    assert_eq!(
        auth.member_role(alice.user).unwrap(),
        roles.get(&alice.user).copied()
    );
    assert_eq!(auth.member_role(bob.user).unwrap(), Some(Role::Editor));
    assert_eq!(auth.member_role(carol.user).unwrap(), None);
}
