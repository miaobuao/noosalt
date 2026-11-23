use protocol_crypto::{DeviceSigningKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

fn enrollment(actor: &Actor, predecessor: UserControlId, seed: u8) -> ControlRecord<DeviceChanges> {
    let device = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
    user_record(
        actor,
        predecessor,
        DeviceChanges {
            enroll: vec![registration(actor.user, &device, seed)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        seed,
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn late_identity_arrival_invalidates_handles_but_duplicate_evidence_does_not() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice]);
    let fact = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&fact).unwrap();
    let grant_seal = seal_index(&kernel, DOMAIN, vec![fact.id()].clone());
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![fact.id()],
        1,
    );
    apply_sealed_domain(&mut kernel, &grant, &grant_seal);
    let caller = alice.caller(&kernel);
    let old = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    kernel.add_identity(bob.identity()).unwrap();
    assert_eq!(
        kernel.read_fact(&old, fact.id()),
        Err(RuleError::StaleGeneration)
    );

    let change = enrollment(&bob, bob.genesis.id(), 70);
    let old = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let control = kernel.observe_user(&change).unwrap();
    assert_eq!(
        kernel.read_fact(&old, fact.id()),
        Err(RuleError::StaleGeneration)
    );
    let fresh = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(kernel.observe_user(&change), Ok(control));
    apply_sealed_domain(&mut kernel, &grant, &grant_seal);
    assert_eq!(
        kernel.add_identity(bob.identity()),
        Err(RuleError::InvalidChange)
    );
    assert_eq!(kernel.read_fact(&fresh, fact.id()), Ok(&fact));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_removal_keeps_identity_dependencies_until_completion_and_regrant_rebinds_them() {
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
            role: Some(Role::Viewer),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &grant);
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let caller = alice.caller(&kernel);
    let fact = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&fact).unwrap();
    let removal_seal = seal_facts(&[&fact]);
    let remove = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        vec![fact.id()],
        2,
    );
    let pending = kernel.observe_domain(DOMAIN, &remove).unwrap();
    let proofs = [(pending, removal_seal.prove(RESOURCE))];
    let old = kernel
        .open_read(&caller, DOMAIN, RESOURCE, &proofs)
        .unwrap();
    let first = kernel
        .observe_user(&enrollment(&bob, bob.genesis.id(), 70))
        .unwrap();
    assert_eq!(
        kernel.read_fact(&old, fact.id()),
        Err(RuleError::StaleGeneration)
    );
    kernel
        .finish_domain(DOMAIN, pending, &removal_seal)
        .unwrap();

    let fresh = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let second = kernel.observe_user(&enrollment(&bob, first, 80)).unwrap();
    assert_eq!(kernel.read_fact(&fresh, fact.id()), Ok(&fact));
    let regrant = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![],
        3,
    );
    let pending = kernel.observe_domain(DOMAIN, &regrant).unwrap();
    let proofs = [(
        pending,
        protocol_types::seal::HistorySealIndex::empty(DOMAIN).prove(RESOURCE),
    )];
    let old = kernel
        .open_read(&caller, DOMAIN, RESOURCE, &proofs)
        .unwrap();
    kernel.observe_user(&enrollment(&bob, second, 90)).unwrap();
    assert_eq!(
        kernel.read_fact(&old, fact.id()),
        Err(RuleError::StaleGeneration)
    );
    kernel
        .finish_domain(
            DOMAIN,
            pending,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert!(
        kernel
            .open_read(&bob.caller(&kernel), DOMAIN, RESOURCE, &[])
            .is_ok()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_recovery_removes_dependencies_from_discarded_fork_members() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut kernel, manager) = setup(&[&alice, &bob, &carol]);
    let branches: Vec<_> = [&bob, &carol]
        .into_iter()
        .enumerate()
        .map(|(i, actor)| {
            domain_record(
                &kernel,
                &alice,
                &alice,
                &manager,
                DomainChange::SetMember {
                    user: actor.user,
                    role: Some(Role::Viewer),
                },
                vec![],
                u8::try_from(i).unwrap(),
            )
        })
        .collect();
    let selected = apply_domain(&mut kernel, &branches[0]);
    apply_domain(&mut kernel, &branches[1]);
    let replacement =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let restore = recovery(&kernel, &alice, selected, &replacement, 3);
    kernel.recover_domain(&restore).unwrap();
    make_ready(&mut kernel, &alice, &replacement, vec![]);
    let caller = alice.caller(&kernel);
    let fact = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&fact).unwrap();
    let fresh = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    for actor in [&bob, &carol] {
        kernel
            .observe_user(&enrollment(actor, actor.genesis.id(), 70))
            .unwrap();
    }
    assert_eq!(kernel.read_fact(&fresh, fact.id()), Ok(&fact));
    assert_eq!(kernel.recover_domain(&restore), Ok(restore.id()));
    assert_eq!(kernel.read_fact(&fresh, fact.id()), Ok(&fact));
}
