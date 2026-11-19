use protocol_crypto::ManagementSigningKey;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, Role};
use replica_kernel::*;

use super::support::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_requests_and_management_signatures_do_not_create_transitive_authority() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut kernel, manager) = setup(&[&alice, &bob, &carol]);
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &grant);
    let generation = kernel.authority(DOMAIN).unwrap().generation();
    let unlawful = domain_record(
        &kernel,
        &bob,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: carol.user,
            role: Some(Role::Viewer),
        },
        vec![],
        2,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &unlawful),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(kernel.authority(DOMAIN).unwrap().generation(), generation);
    let promote = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Manager {
                editors: false,
                viewers: true,
            }),
        },
        vec![],
        3,
    );
    apply_domain(&mut kernel, &promote);
    for role in [
        Role::Owner,
        Role::Manager {
            editors: true,
            viewers: true,
        },
        Role::Editor,
    ] {
        let unlawful = domain_record(
            &kernel,
            &bob,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: carol.user,
                role: Some(role),
            },
            vec![],
            4,
        );
        assert!(kernel.observe_domain(DOMAIN, &unlawful).is_err());
    }
    let allowed = domain_record(
        &kernel,
        &bob,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: carol.user,
            role: Some(Role::Viewer),
        },
        vec![],
        5,
    );
    apply_domain(&mut kernel, &allowed);
    let authority = kernel.authority(DOMAIN).unwrap();
    assert_eq!(authority.can_read(carol.user), Ok(()));
    assert_eq!(
        authority.can_edit(carol.user),
        Err(RuleError::NotAuthorized)
    );
    let generation = authority.generation();
    assert_eq!(
        kernel.observe_domain(DOMAIN, &allowed),
        Ok(DomainControlId::from_object_id(allowed.object_id()))
    );
    assert_eq!(kernel.authority(DOMAIN).unwrap().generation(), generation);

    let private_domain = AccessDomainId::from_bytes([0xaa; 32]);
    let private_key =
        ManagementSigningKey::generate(ControlScope::Domain(private_domain), &mut Entropy(100))
            .unwrap();
    let anchor = DomainGenesis::sign(
        private_domain,
        alice.reference(&kernel),
        Appointment::new(0, alice.subject(), &private_key).unwrap(),
        alice.reference(&kernel),
        protocol_crypto::DomainIndexKey::from_bytes(private_domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([6; 32]),
        &alice.device,
    )
    .unwrap();
    kernel
        .create_domain(&alice.caller(&kernel), &anchor)
        .unwrap();
    assert_eq!(
        kernel.authority(private_domain).unwrap().can_read(bob.user),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.observe_domain(private_domain, &allowed),
        Err(RuleError::WrongScope)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn management_and_recovery_forks_fail_closed_in_both_orders() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (kernel, manager) = setup(&[&alice, &bob, &carol]);
    let records = [
        domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.user,
                role: Some(Role::Editor),
            },
            vec![],
            1,
        ),
        domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: carol.user,
                role: Some(Role::Viewer),
            },
            vec![],
            2,
        ),
    ];
    for order in [[0, 1], [1, 0]] {
        let (mut kernel, _) = setup(&[&alice, &bob, &carol]);
        for index in order {
            apply_domain(&mut kernel, &records[index]);
        }
        assert_eq!(
            kernel.authority(DOMAIN).unwrap().status(),
            ControlStatus::Fork
        );
        assert_eq!(
            kernel.authority(DOMAIN).unwrap().can_edit(alice.user),
            Err(RuleError::ControlFork)
        );
        let fresh = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100))
            .unwrap();
        let selected = DomainControlId::from_object_id(records[0].object_id());
        let resolution = recovery(&kernel, &alice, selected, &fresh, 3);
        let alternate_key =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(101))
                .unwrap();
        let alternate = recovery(&kernel, &alice, selected, &alternate_key, 4);
        kernel.recover_domain(&resolution).unwrap();
        // A recovery appointment cannot silently choose the more permissive
        // branch. Regranting access needs a separate explicit member change.
        assert_eq!(
            kernel.authority(DOMAIN).unwrap().can_edit(bob.user),
            Err(RuleError::NotAuthorized)
        );
        assert_eq!(
            kernel.authority(DOMAIN).unwrap().can_read(carol.user),
            Err(RuleError::NotAuthorized)
        );
        kernel.recover_domain(&alternate).unwrap();
        assert_eq!(
            kernel.authority(DOMAIN).unwrap().status(),
            ControlStatus::Fork
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ownership_transfer_closes_old_management_and_old_root_recovery() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &grant);
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let old_control = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let stale_recovery = recovery(&kernel, &alice, old_control, &fresh, 2);
    let transfer = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::TransferOwnership {
            to: bob.user,
            manager: Appointment::new(1, bob.subject(), &fresh).unwrap(),
            host: bob.reference(&kernel),
        },
        vec![],
        3,
    );
    let transferred = apply_domain(&mut kernel, &transfer);
    assert_eq!(
        kernel.recover_domain(&stale_recovery),
        Err(RuleError::StaleRecovery)
    );
    let current_but_old_owner = recovery(&kernel, &alice, transferred, &fresh, 4);
    assert_eq!(
        kernel.recover_domain(&current_but_old_owner),
        Err(RuleError::OwnershipUnproven)
    );
    let attempt = domain_record(
        &kernel,
        &alice,
        &bob,
        &fresh,
        DomainChange::SetMember {
            user: alice.user,
            role: Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
        },
        vec![],
        5,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &attempt),
        Err(RuleError::NotAuthorized)
    );
    let newest =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(101)).unwrap();
    let new_owner_recovery = recovery(&kernel, &bob, transferred, &newest, 6);
    kernel.recover_domain(&new_owner_recovery).unwrap();
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().manager().unwrap().host,
        bob.subject()
    );
    // A known historical request remains an idempotent fact, not renewed power.
    let generation = kernel.authority(DOMAIN).unwrap().generation();
    assert!(kernel.observe_domain(DOMAIN, &grant).is_ok());
    assert_eq!(kernel.authority(DOMAIN).unwrap().generation(), generation);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_cannot_smuggle_an_ancestor_or_reuse_an_old_management_secret() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, original_key) = setup(&[&alice, &bob]);
    let first = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let handoff = domain_record(
        &kernel,
        &alice,
        &alice,
        &original_key,
        DomainChange::Handoff {
            manager: Appointment::new(1, alice.subject(), &fresh).unwrap(),
            host: alice.reference(&kernel),
        },
        vec![],
        1,
    );
    let current = apply_domain(&mut kernel, &handoff);
    let generation = kernel.authority(DOMAIN).unwrap().generation();
    let reuse = domain_record(
        &kernel,
        &alice,
        &alice,
        &fresh,
        DomainChange::Handoff {
            manager: Appointment::new(2, alice.subject(), &original_key).unwrap(),
            host: alice.reference(&kernel),
        },
        vec![],
        2,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &reuse),
        Err(RuleError::InvalidChange)
    );
    let reuse_recovery = recovery(&kernel, &alice, current, &original_key, 3);
    assert_eq!(
        kernel.recover_domain(&reuse_recovery),
        Err(RuleError::InvalidChange)
    );

    let newest =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(101)).unwrap();
    let mut rollback = recovery(&kernel, &alice, current, &newest, 4);
    rollback.parents = CanonicalSet::new(vec![first, current]);
    rollback.selected = first;
    let rollback = replica_kernel::authority::DomainRecovery::sign(rollback, &alice.root).unwrap();
    assert_eq!(
        kernel.recover_domain(&rollback),
        Err(RuleError::StaleRecovery)
    );
    assert_eq!(kernel.authority(DOMAIN).unwrap().generation(), generation);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_signed_control_field_is_bound_before_a_deny_barrier_is_installed() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let original = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![],
        1,
    );
    for field in 0..8 {
        let mut modified = original.clone();
        match field {
            0 => modified.request.body.term += 1,
            1 => modified.request.body.nonce = IntentNonce::from_bytes([99; 32]),
            2 => {
                modified.request.body.action.change = DomainChange::SetMember {
                    user: bob.user,
                    role: Some(Role::Editor),
                }
            }
            3 => {
                modified.request.body.action.seal = protocol_types::seal::HistorySeal {
                    root: HistorySealId::from_bytes([99; 32]),
                }
            }
            4 => {
                modified.host.control =
                    UserControlId::from_object_id(ObjectId::from_bytes([99; 32]))
            }
            5 => modified.request.body.requester = bob.reference(&kernel),
            6 => modified.request.signature = Ed25519Signature::from_bytes([0; 64]),
            _ => modified.signature = Ed25519Signature::from_bytes([0; 64]),
        }
        assert_ne!(modified.object_id(), original.object_id());
        assert!(
            kernel.observe_domain(DOMAIN, &modified).is_err(),
            "field {field}"
        );
        assert_eq!(kernel.authority(DOMAIN).unwrap().generation(), 0);
        assert_eq!(
            kernel.authority(DOMAIN).unwrap().status(),
            ControlStatus::Ready
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_seed_member_changes_preserve_role_rules_and_idempotency() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let mut seed = 0x1234_5678_u32;
    let mut previous = None;
    for step in 0..32 {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let role = match seed % 3 {
            0 => None,
            1 => Some(Role::Viewer),
            _ => Some(Role::Editor),
        };
        if role == previous {
            continue;
        }
        let record = domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.user,
                role,
            },
            vec![],
            step,
        );
        let id = apply_domain(&mut kernel, &record);
        let authority = kernel.authority(DOMAIN).unwrap();
        assert_eq!(authority.can_read(bob.user).is_ok(), role.is_some());
        assert_eq!(
            authority.can_edit(bob.user).is_ok(),
            role == Some(Role::Editor)
        );
        let generation = authority.generation();
        assert_eq!(kernel.observe_domain(DOMAIN, &record), Ok(id));
        assert_eq!(kernel.authority(DOMAIN).unwrap().generation(), generation);
        previous = role;
    }
}
