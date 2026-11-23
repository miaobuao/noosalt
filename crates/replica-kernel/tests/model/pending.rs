use protocol_crypto::{DeviceSigner, DeviceSigningKey, DomainIndexKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::identity::{DeviceChanges, UserRecovery};
use replica_kernel::*;

use super::support::*;

#[path = "pending/metadata.rs"]
mod metadata;

fn append(
    kernel: &mut Kernel,
    owner: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: Vec<FactId>,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let record_seal = seal_index(kernel, DOMAIN, seal.clone());
    let record = domain_record(kernel, owner, owner, manager, change, seal, nonce);
    apply_sealed_domain(kernel, &record, &record_seal);
    record
}

fn rotate(
    kernel: &mut Kernel,
    owner: &Actor,
    manager: &ManagementSigningKey,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let prepared = kernel
        .prepare_key_distribution(
            &owner.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([nonce; 32]),
            &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(nonce),
        )
        .unwrap();
    append(
        kernel,
        owner,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        vec![],
        nonce,
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_key_and_history_evidence_cross_pending_seals_without_opening_capabilities() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut remote, manager) = setup(&[&alice, &bob]);
    let initial = rotate(&mut remote, &alice, &manager, 1);
    let policy = DomainControlId::from_object_id(initial.object_id());
    let secret = phase_secret(&remote, &alice);
    let fact = file(&remote, &alice, vec![], 1);
    remote.retain_history_candidate(&fact).unwrap();
    let add = append(
        &mut remote,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![fact.id()],
        2,
    );
    let current = rotate(&mut remote, &alice, &manager, 3);
    let caller = alice.caller(&remote);
    let plan = remote
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![bob.user]),
            IntentNonce::from_bytes([4; 32]),
        )
        .unwrap();
    let grant = remote
        .prepare_history_key_grant(&caller, &plan, &secret, &mut Entropy(5))
        .unwrap();
    let history = append(
        &mut remote,
        &alice,
        &manager,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        vec![],
        4,
    );

    let (mut local, _) = setup(&[&alice, &bob]);
    let records = [initial, add, current, history];
    let mut ids = Vec::new();
    for record in &records {
        ids.push(local.observe_domain(DOMAIN, record).unwrap());
        assert_eq!(
            local.authority(DOMAIN).unwrap().can_read(alice.user),
            Ok(())
        );
        assert_eq!(
            local.authority(DOMAIN).unwrap().can_read(bob.user),
            Err(RuleError::NotAuthorized)
        );
        assert_eq!(
            local.authority(DOMAIN).unwrap().can_edit(alice.user),
            Err(RuleError::WaitingSeal)
        );
    }
    let caller = alice.caller(&local);
    assert!(matches!(
        local.open_key_publication(&caller, DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        local.open_history_key_publication(&caller, DOMAIN, ids[3]),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        local.historical_phase_secret_source(DOMAIN, policy),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        local.sign_domain_control_candidate(&caller, records[3].request.clone(), &manager),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        local.check_domain_control_preparation(alice.subject(), &records[3].request),
        Err(RuleError::WaitingSeal)
    ));
    for id in &ids[1..] {
        let seal = if *id == ids[1] {
            seal_facts(&[&fact])
        } else {
            protocol_types::seal::HistorySealIndex::empty(DOMAIN)
        };
        assert_eq!(
            local.finish_domain(DOMAIN, *id, &seal),
            Err(RuleError::WaitingSeal)
        );
    }

    local
        .finish_domain(
            DOMAIN,
            ids[0],
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert_eq!(
        local.finish_domain(DOMAIN, ids[1], &seal_facts(&[&fact])),
        Err(RuleError::MissingFact(fact.id()))
    );
    local.retain_history_candidate(&fact).unwrap();
    local
        .finish_domain(DOMAIN, ids[1], &seal_facts(&[&fact]))
        .unwrap();
    // An introducing seal opens only membership. Later key and grant controls
    // still cannot publish or decrypt until their own chain is completed.
    assert_eq!(local.authority(DOMAIN).unwrap().can_read(bob.user), Ok(()));
    let bob_caller = bob.caller(&local);
    assert!(matches!(
        local.open_historical_phase_secret_handle(&bob_caller, DOMAIN, ids[3]),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        local.open_current_phase_secret(&bob_caller, DOMAIN, &bob.receiving),
        Err(RuleError::WaitingSeal)
    ));
    local
        .finish_domain(
            DOMAIN,
            ids[2],
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    local
        .finish_domain(
            DOMAIN,
            ids[3],
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let handle = local
        .open_historical_phase_secret_handle(&bob_caller, DOMAIN, ids[3])
        .unwrap();
    let binding = local.historical_phase_secret_binding(&handle).unwrap();
    assert!(
        local
            .decrypt_historical_phase_secret(&handle, &bob.receiving)
            .unwrap()
            .verify_commitment(&binding.context, binding.commitment)
    );
    assert_eq!(
        local.authority(DOMAIN).unwrap().current_control(),
        remote.authority(DOMAIN).unwrap().current_control()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn membership_completion_follows_continuity_not_the_nearest_pending_parent() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut remote, manager) = setup_ready(&[&alice, &bob]);
    let (mut local, _) = setup_ready(&[&alice, &bob]);
    let mut ids = Vec::new();
    for (nonce, role) in [(1, Some(Role::Viewer)), (2, Some(Role::Editor))] {
        let record = append(
            &mut remote,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.user,
                role,
            },
            vec![],
            nonce,
        );
        ids.push(local.observe_domain(DOMAIN, &record).unwrap());
    }
    assert_eq!(
        local.authority(DOMAIN).unwrap().can_read(bob.user),
        Err(RuleError::NotAuthorized)
    );
    local
        .finish_domain(
            DOMAIN,
            ids[0],
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert_eq!(local.authority(DOMAIN).unwrap().can_read(bob.user), Ok(()));
    assert_eq!(
        local.authority(DOMAIN).unwrap().can_edit(bob.user),
        Err(RuleError::WaitingSeal)
    );
    for (nonce, role) in [(3, None), (4, Some(Role::Editor))] {
        let record = append(
            &mut remote,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.user,
                role,
            },
            vec![],
            nonce,
        );
        ids.push(local.observe_domain(DOMAIN, &record).unwrap());
        assert_eq!(
            local.authority(DOMAIN).unwrap().can_read(bob.user),
            Err(RuleError::NotAuthorized)
        );
    }
    // Retrying the old introduction cannot open the later re-addition's latch.
    for id in &ids[..3] {
        local
            .finish_domain(
                DOMAIN,
                *id,
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            )
            .unwrap();
        assert_eq!(
            local.authority(DOMAIN).unwrap().can_read(bob.user),
            Err(RuleError::NotAuthorized)
        );
    }
    local
        .finish_domain(
            DOMAIN,
            ids[3],
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert_eq!(local.authority(DOMAIN).unwrap().can_edit(bob.user), Ok(()));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_retains_every_intermediate_narrowing_and_closes_all_abandoned_controls() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut remote, manager) = setup_ready(&[&alice, &bob, &carol]);
    let (mut local, _) = setup_ready(&[&alice, &bob, &carol]);
    let older = local.authority(DOMAIN).unwrap().current_control().unwrap();
    for (nonce, user) in [(1, bob.user), (2, carol.user)] {
        let record = append(
            &mut remote,
            &alice,
            &manager,
            DomainChange::SetMember {
                user,
                role: Some(Role::Editor),
            },
            vec![],
            nonce,
        );
        apply_domain(&mut local, &record);
    }
    let base = local.authority(DOMAIN).unwrap().current_control().unwrap();
    let mut records = Vec::new();
    for (nonce, user, role) in [
        (3, bob.user, None),
        (4, bob.user, Some(Role::Editor)),
        (5, carol.user, Some(Role::Viewer)),
        (6, carol.user, Some(Role::Editor)),
    ] {
        let record = append(
            &mut remote,
            &alice,
            &manager,
            DomainChange::SetMember { user, role },
            vec![],
            nonce,
        );
        local.observe_domain(DOMAIN, &record).unwrap();
        records.push(record);
    }
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let stale = recovery(&local, &alice, older, &fresh, 7);
    assert_eq!(local.recover_domain(&stale), Err(RuleError::StaleRecovery));
    let reused = recovery(&local, &alice, base, &manager, 7);
    assert_eq!(local.recover_domain(&reused), Err(RuleError::InvalidChange));
    let restore = recovery(&local, &alice, base, &fresh, 7);
    let alternate_key =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(101)).unwrap();
    let alternate = recovery(&local, &alice, base, &alternate_key, 8);
    local.recover_domain(&restore).unwrap();
    let authority = local.authority(DOMAIN).unwrap();
    assert_eq!(authority.can_read(bob.user), Err(RuleError::NotAuthorized));
    assert_eq!(authority.can_read(carol.user), Ok(()));
    assert_eq!(
        authority.can_edit(carol.user),
        Err(RuleError::NotAuthorized)
    );
    for record in &records {
        let id = DomainControlId::from_object_id(record.object_id());
        assert!(local.authority(DOMAIN).unwrap().pending(id).is_none());
        assert_eq!(
            local.finish_domain(
                DOMAIN,
                id,
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN)
            ),
            Err(RuleError::ClosedPhase)
        );
    }
    let successor = append(
        &mut remote,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![],
        9,
    );
    assert_eq!(
        local.observe_domain(DOMAIN, &successor),
        Err(RuleError::ClosedPhase)
    );
    // A competing recovery at the identical original cut remains evidence of
    // a fork even after its unresolved ancestors were closed by the first one.
    local.recover_domain(&alternate).unwrap();
    assert_eq!(
        local.authority(DOMAIN).unwrap().status(),
        ControlStatus::Fork
    );
    assert_eq!(
        local.authority(DOMAIN).unwrap().can_read(alice.user),
        Err(RuleError::ControlFork)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn early_pending_management_hosts_remain_dependencies_after_later_handoffs_and_removals() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut remote, first) = setup_ready(&[&alice, &bob, &carol]);
    let (mut local, _) = setup_ready(&[&alice, &bob, &carol]);
    for (nonce, user) in [(1, bob.user), (2, carol.user)] {
        let record = append(
            &mut remote,
            &alice,
            &first,
            DomainChange::SetMember {
                user,
                role: Some(Role::Manager {
                    editors: true,
                    viewers: true,
                }),
            },
            vec![],
            nonce,
        );
        apply_domain(&mut local, &record);
    }
    let keys: Vec<_> = (100..=102)
        .map(|seed| {
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(seed))
                .unwrap()
        })
        .collect();
    let mut ids = Vec::new();
    for (index, (host, next_host)) in [(&alice, &bob), (&bob, &carol), (&carol, &alice)]
        .into_iter()
        .enumerate()
    {
        let previous = if index == 0 { &first } else { &keys[index - 1] };
        let record = domain_record(
            &remote,
            &alice,
            host,
            previous,
            DomainChange::Handoff {
                manager: Appointment::new(index as u64 + 1, next_host.subject(), &keys[index])
                    .unwrap(),
                host: next_host.reference(&remote),
            },
            vec![],
            3 + u8::try_from(index).unwrap(),
        );
        apply_domain(&mut remote, &record);
        ids.push(local.observe_domain(DOMAIN, &record).unwrap());
    }
    for (nonce, user) in [(6, bob.user), (7, carol.user)] {
        let record = append(
            &mut remote,
            &alice,
            &keys[2],
            DomainChange::SetMember { user, role: None },
            vec![],
            nonce,
        );
        ids.push(local.observe_domain(DOMAIN, &record).unwrap());
    }
    let device = DeviceSigningKey::generate(&mut Entropy(110)).unwrap();
    let subject = Subject {
        user: bob.user,
        device: device.device_id(),
    };
    let user_key =
        ManagementSigningKey::generate(ControlScope::User(bob.user), &mut Entropy(111)).unwrap();
    let retire = UserRecovery::sign(
        CanonicalSet::new(vec![bob.genesis.id()]),
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(bob.user, &device, 112)],
            retire: CanonicalSet::new(vec![bob.subject().device]),
            next_manager: Some(Appointment::new(1, subject, &user_key).unwrap()),
        },
        IntentNonce::from_bytes([8; 32]),
        &bob.root,
    )
    .unwrap();
    local.recover_user(&retire).unwrap();
    assert_eq!(
        local.authority(DOMAIN).unwrap().can_read(alice.user),
        Err(RuleError::ManagementHostUnavailable)
    );
    for id in &ids {
        local
            .finish_domain(
                DOMAIN,
                *id,
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            )
            .unwrap();
    }
    assert_eq!(
        local.authority(DOMAIN).unwrap().can_read(alice.user),
        Err(RuleError::ManagementHostUnavailable)
    );
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(113)).unwrap();
    let restore = recovery(&local, &alice, *ids.last().unwrap(), &fresh, 9);
    local.recover_domain(&restore).unwrap();
    assert_eq!(
        local.authority(DOMAIN).unwrap().can_read(alice.user),
        Ok(())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_cannot_erase_an_intermediate_pending_ownership_transfer() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut remote, first) = setup_ready(&[&alice, &bob]);
    let (mut local, _) = setup_ready(&[&alice, &bob]);
    let record = append(
        &mut remote,
        &alice,
        &first,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    let base = apply_domain(&mut local, &record);
    let next =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let last =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(101)).unwrap();
    let mut ids = Vec::new();
    for (owner, target, manager, new_key, term) in [
        (&alice, &bob, &first, &next, 1),
        (&bob, &alice, &next, &last, 2),
    ] {
        let record = domain_record(
            &remote,
            owner,
            owner,
            manager,
            DomainChange::TransferOwnership {
                to: target.user,
                manager: Appointment::new(term, target.subject(), new_key).unwrap(),
                host: target.reference(&remote),
            },
            vec![],
            u8::try_from(term).unwrap() + 1,
        );
        apply_domain(&mut remote, &record);
        ids.push(local.observe_domain(DOMAIN, &record).unwrap());
    }
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(102)).unwrap();
    let restore = recovery(&local, &alice, base, &fresh, 4);
    assert_eq!(
        local.recover_domain(&restore),
        Err(RuleError::OwnershipUnproven)
    );
    for id in &ids {
        local
            .finish_domain(
                DOMAIN,
                *id,
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            )
            .unwrap();
    }
    let restore = recovery(&local, &alice, ids[1], &fresh, 4);
    local.recover_domain(&restore).unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn siblings_of_a_pending_control_remain_a_fork_before_and_after_membership_completion() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut remote, manager) = setup_ready(&[&alice, &bob]);
    let (mut local, _) = setup_ready(&[&alice, &bob]);
    let introduction = append(
        &mut remote,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![],
        1,
    );
    let siblings: Vec<_> = [
        Role::Editor,
        Role::Manager {
            editors: true,
            viewers: true,
        },
    ]
    .into_iter()
    .enumerate()
    .map(|(index, role)| {
        domain_record(
            &remote,
            &alice,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.user,
                role: Some(role),
            },
            vec![],
            u8::try_from(index).unwrap() + 2,
        )
    })
    .collect();
    let base = local.observe_domain(DOMAIN, &introduction).unwrap();
    let ids: Vec<_> = siblings
        .iter()
        .rev()
        .map(|record| local.observe_domain(DOMAIN, record).unwrap())
        .collect();
    assert_eq!(
        local.finish_domain(
            DOMAIN,
            ids[0],
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN)
        ),
        Err(RuleError::WaitingSeal)
    );
    for finished in [false, true] {
        if finished {
            local
                .finish_domain(
                    DOMAIN,
                    base,
                    &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
                )
                .unwrap();
        }
        assert_eq!(
            local.authority(DOMAIN).unwrap().status(),
            ControlStatus::Fork
        );
        for actor in [&alice, &bob] {
            assert_eq!(
                local.authority(DOMAIN).unwrap().can_read(actor.user),
                Err(RuleError::ControlFork)
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_successor_cannot_repair_an_invalid_predecessor_seal_or_enable_its_new_member() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup_ready(&[&alice, &bob]);
    let base = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let parent = file(&kernel, &alice, vec![], 1);
    let child = file(&kernel, &alice, vec![parent.id()], 2);
    kernel.retain_history_candidate(&parent).unwrap();
    kernel.retain_history_candidate(&child).unwrap();
    let first = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![child.id()],
        1,
    );
    let first_id = kernel.observe_domain(DOMAIN, &first).unwrap();
    let mut next = first.request.body.clone();
    next.predecessor = first_id;
    next.nonce = IntentNonce::from_bytes([2; 32]);
    next.action.change = DomainChange::SetMember {
        user: bob.user,
        role: Some(Role::Editor),
    };
    next.action.seal = seal_index(&kernel, DOMAIN, vec![parent.id()]).commitment();
    let second = ControlRecord::sign(
        SignedRequest::sign(next, &alice.device).unwrap(),
        alice.reference(&kernel),
        &manager,
    )
    .unwrap();
    let second_id = kernel.observe_domain(DOMAIN, &second).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, first_id, &seal_facts(&[&child])),
        Err(RuleError::NonClosedSeal)
    );
    assert_eq!(
        kernel.finish_domain(DOMAIN, second_id, &seal_facts(&[&parent])),
        Err(RuleError::WaitingSeal)
    );
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(bob.user),
        Err(RuleError::NotAuthorized)
    );
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let restore = recovery(&kernel, &alice, base, &fresh, 3);
    kernel.recover_domain(&restore).unwrap();
    assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(parent.id()));
    assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(child.id()));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn an_early_pending_removal_retains_only_its_unfinished_identity_dependency() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut remote, manager) = setup_ready(&[&alice, &bob, &carol]);
    let (mut local, _) = setup_ready(&[&alice, &bob, &carol]);
    let add = append(
        &mut remote,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![],
        1,
    );
    apply_domain(&mut local, &add);
    let rotated = rotate(&mut remote, &alice, &manager, 2);
    apply_domain(&mut local, &rotated);
    let fact = file(&remote, &alice, vec![], 1);
    remote.retain_history_candidate(&fact).unwrap();
    local.retain_history_candidate(&fact).unwrap();
    let mut removal = None;
    let mut proofs = Vec::new();
    for (nonce, user, role) in [
        (3, bob.user, None),
        (4, carol.user, Some(Role::Viewer)),
        (5, carol.user, Some(Role::Editor)),
    ] {
        let record = append(
            &mut remote,
            &alice,
            &manager,
            DomainChange::SetMember { user, role },
            if nonce == 3 { vec![fact.id()] } else { vec![] },
            nonce,
        );
        let id = local.observe_domain(DOMAIN, &record).unwrap();
        let index = if nonce == 3 {
            seal_facts(&[&fact])
        } else {
            protocol_types::seal::HistorySealIndex::empty(DOMAIN)
        };
        proofs.push((id, index.prove(RESOURCE)));
        if nonce == 3 {
            removal = Some(id);
        }
    }
    let caller = alice.caller(&local);
    let reader = local.open_read(&caller, DOMAIN, RESOURCE, &proofs).unwrap();
    let device = DeviceSigningKey::generate(&mut Entropy(100)).unwrap();
    let enrolled = local
        .observe_user(&user_record(
            &bob,
            bob.genesis.id(),
            DeviceChanges {
                enroll: vec![registration(bob.user, &device, 101)],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            6,
        ))
        .unwrap();
    assert_eq!(
        local.read_fact(&reader, fact.id()),
        Err(RuleError::StaleGeneration)
    );
    local
        .finish_domain(DOMAIN, removal.unwrap(), &seal_facts(&[&fact]))
        .unwrap();
    let reader = local
        .open_read(&caller, DOMAIN, RESOURCE, &proofs[1..])
        .unwrap();
    let device = DeviceSigningKey::generate(&mut Entropy(102)).unwrap();
    local
        .observe_user(&user_record(
            &bob,
            enrolled,
            DeviceChanges {
                enroll: vec![registration(bob.user, &device, 103)],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            7,
        ))
        .unwrap();
    assert_eq!(local.read_fact(&reader, fact.id()), Ok(&fact));
}
