use protocol_crypto::ManagementSigningKey;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::files::ResourceMetadata;
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

#[path = "history/commitment.rs"]
mod commitment;
#[path = "history/resource_basis.rs"]
mod resource_basis;
#[path = "history/resource_chains.rs"]
mod resource_chains;
#[path = "history/resource_seals.rs"]
mod resource_seals;

const DELIVERY_ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_genesis_binding_is_confirmed_independently_of_candidate_arrival_order() {
    let alice = Actor::new(10);
    let (template, manager) = setup(&[&alice]);
    let first = file(&template, &alice, vec![], 1);
    let second = file(&template, &alice, vec![], 2);
    assert_ne!(first.id(), second.id());
    let seal = domain_record(
        &template,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![first.id()],
        1,
    );
    for order in DELIVERY_ORDERS {
        let (mut kernel, _) = setup(&[&alice]);
        let id = DomainControlId::from_object_id(seal.object_id());
        for event in order {
            match event {
                0 => {
                    kernel.retain_history_candidate(&first).unwrap();
                }
                1 => {
                    kernel.retain_history_candidate(&second).unwrap();
                }
                _ => {
                    kernel.observe_domain(DOMAIN, &seal).unwrap();
                }
            }
            if kernel.authority(DOMAIN).unwrap().has_control(id) {
                match kernel.finish_domain(DOMAIN, id, &seal_facts(&[&first])) {
                    Ok(()) | Err(RuleError::MissingFact(_)) => {}
                    Err(error) => panic!("order {order:?}: {error}"),
                }
            }
        }
        let authority = kernel.authority(DOMAIN).unwrap();
        assert_eq!(authority.current_control(), Ok(id));
        assert!(authority.is_confirmed(first.id()));
        assert!(!authority.is_confirmed(second.id()));
        let reader = kernel
            .open_read(&alice.caller(&kernel), DOMAIN, RESOURCE, &[])
            .unwrap();
        assert_eq!(
            kernel.file_history(&reader).unwrap().versions(),
            [first.id()]
        );
        let conflicting_seal = domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::Seal,
            vec![second.id()],
            2,
        );
        let conflict = kernel.observe_domain(DOMAIN, &conflicting_seal).unwrap();
        assert_eq!(
            kernel.finish_domain(DOMAIN, conflict, &seal_facts(&[&second])),
            Err(RuleError::InvalidResourceMetadata)
        );
        assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(first.id()));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn concurrent_file_versions_from_one_writer_are_preserved_in_all_delivery_orders() {
    let alice = Actor::new(10);
    let (template, manager) = setup(&[&alice]);
    let init = file(&template, &alice, vec![], 1);
    let first = file(&template, &alice, vec![init.id()], 2);
    let second = file(&template, &alice, vec![init.id()], 3);
    assert_ne!(first.id(), second.id());
    let seal = domain_record(
        &template,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![init.id(), first.id(), second.id()],
        1,
    );
    for order in DELIVERY_ORDERS {
        let (mut kernel, _) = setup(&[&alice]);
        let caller = alice.caller(&kernel);
        kernel.retain_history_candidate(&init).unwrap();
        let id = DomainControlId::from_object_id(seal.object_id());
        for event in order {
            match event {
                0 | 1 => {
                    let version = [&first, &second][event];
                    kernel.retain_history_candidate(version).unwrap();
                }
                _ => {
                    kernel.observe_domain(DOMAIN, &seal).unwrap();
                }
            }
            if kernel.authority(DOMAIN).unwrap().has_control(id) {
                match kernel.finish_domain(DOMAIN, id, &seal_facts(&[&init, &first, &second])) {
                    Ok(()) | Err(RuleError::MissingFact(_)) => {}
                    Err(error) => panic!("order {order:?}: {error}"),
                }
            }
        }
        assert_eq!(kernel.authority(DOMAIN).unwrap().current_control(), Ok(id));
        for version in [&first, &second] {
            assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(version.id()));
            assert_eq!(kernel.retain_history_candidate(version), Ok(version.id()));
        }
        let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
        let mut concurrent = [first.id(), second.id()];
        concurrent.sort_unstable();
        let history = kernel.file_history(&reader).unwrap();
        assert_eq!(
            history.versions(),
            [init.id(), concurrent[0], concurrent[1]]
        );
        assert_eq!(history.current(), Some(concurrent[1]));

        // Choosing one payload replaces only the explicitly observed versions.
        let resolution = file(&kernel, &alice, vec![first.id(), second.id()], 2);
        assert_eq!(
            file_version(&resolution).content,
            file_version(&first).content
        );
        assert_ne!(resolution.id(), first.id());
        let prepared = kernel.prepare_admission(&caller, &resolution).unwrap();
        kernel.commit_admission(prepared).unwrap();
        let resolved_seal = seal_index(&kernel, DOMAIN, vec![resolution.id()]);
        let resolved = domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::Seal,
            vec![resolution.id()],
            2,
        );
        apply_sealed_domain(&mut kernel, &resolved, &resolved_seal);
        let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
        assert_eq!(
            kernel.file_history(&reader).unwrap().current(),
            Some(resolution.id())
        );
        for version in [&init, &first, &second, &resolution] {
            assert_eq!(kernel.read_fact(&reader, version.id()).unwrap(), version);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn removal_preserves_confirmed_authors_and_unconfirmed_work_without_backfilling() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let add = domain_record(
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
    apply_domain(&mut kernel, &add);
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let alice_caller = alice.caller(&kernel);
    let alice_caller_work = kernel.open_local_work(&alice_caller).unwrap();
    let bob_caller = bob.caller(&kernel);
    let bob_caller_work = kernel.open_local_work(&bob_caller).unwrap();
    let init = file(&kernel, &bob, vec![], 1);
    kernel.retain_history_candidate(&init).unwrap();
    kernel.preserve_work(&bob_caller_work, &init).unwrap();
    let offline_bob = file(&kernel, &bob, vec![init.id()], 2);
    let offline_alice = file(&kernel, &alice, vec![init.id()], 3);
    kernel
        .preserve_work(&bob_caller_work, &offline_bob)
        .unwrap();
    kernel
        .preserve_work(&alice_caller_work, &offline_alice)
        .unwrap();
    kernel.retain_history_candidate(&offline_bob).unwrap();
    let remove_seal = seal_index(&kernel, DOMAIN, vec![init.id()]);
    let remove = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        vec![init.id()],
        2,
    );
    apply_sealed_domain(&mut kernel, &remove, &remove_seal);
    make_ready(&mut kernel, &alice, &manager, vec![]);
    assert_eq!(
        kernel.work_disposition(&bob_caller_work, init.id()),
        Ok(WorkDisposition::Confirmed)
    );
    assert_eq!(
        kernel.work_disposition(&bob_caller_work, offline_bob.id()),
        Ok(WorkDisposition::LocalOnly)
    );
    assert_eq!(
        kernel.work_disposition(&alice_caller_work, offline_alice.id()),
        Ok(WorkDisposition::NeedsRepublication)
    );
    assert_eq!(
        kernel.work(&bob_caller_work, offline_bob.id()).unwrap(),
        &offline_bob
    );
    assert!(matches!(
        kernel.open_read(&bob_caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(kernel.retain_history_candidate(&init), Ok(init.id()));

    let valid_successor = file(&kernel, &alice, vec![init.id()], 4);
    let prepared = kernel
        .prepare_admission(&alice_caller, &valid_successor)
        .unwrap();
    kernel.commit_admission(prepared).unwrap();
    // A closed-phase file version cannot be a parent of a current version.
    let smuggled = file(&kernel, &alice, vec![offline_bob.id()], 5);
    assert!(matches!(
        kernel.prepare_admission(&alice_caller, &smuggled),
        Err(RuleError::ClosedPhase)
    ));
    kernel.retain_history_candidate(&smuggled).unwrap();
    let descendant = file(&kernel, &alice, vec![smuggled.id()], 6);
    kernel.retain_history_candidate(&descendant).unwrap();
    let reader = kernel
        .open_read(&alice_caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [init.id(), valid_successor.id()]
    );
    assert_eq!(
        kernel.read_fact(&reader, offline_bob.id()),
        Err(RuleError::ClosedPhase)
    );
    // Adoption republishes opaque file bytes on a legal base, preserving audit.
    let mut adopted = file(&kernel, &alice, vec![init.id()], 2).body().clone();
    let ResourceMetadata::File(version) = &mut adopted.metadata else {
        unreachable!()
    };
    version.adopted_from = Some(offline_bob.id());
    let adopted = seal_fact(&kernel, &alice, adopted, &alice.device);
    let prepared = kernel.prepare_admission(&alice_caller, &adopted).unwrap();
    kernel.commit_admission(prepared).unwrap();
    assert_ne!(adopted.id(), offline_bob.id());
    assert_eq!(
        kernel.work(&bob_caller_work, offline_bob.id()).unwrap(),
        &offline_bob
    );

    let backfill = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![offline_bob.id()],
        3,
    );
    let id = kernel.observe_domain(DOMAIN, &backfill).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, id, &seal_facts(&[&offline_bob])),
        Err(RuleError::ClosedPhase)
    );
    assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(init.id()));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_preserves_confirmation_evidence_and_both_conflicting_versions() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let caller = alice.caller(&kernel);
    let caller_work = kernel.open_local_work(&caller).unwrap();
    let init = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&init).unwrap();
    let common_seal = seal_index(&kernel, DOMAIN, vec![init.id()]);
    let common = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![init.id()],
        1,
    );
    apply_sealed_domain(&mut kernel, &common, &common_seal);
    let first = file(&kernel, &alice, vec![init.id()], 2);
    let second = file(&kernel, &alice, vec![init.id()], 3);
    for fact in [&first, &second] {
        kernel.retain_history_candidate(fact).unwrap();
        kernel.preserve_work(&caller_work, fact).unwrap();
    }
    let seal_first_seal = seal_index(&kernel, DOMAIN, vec![first.id()]);
    let seal_first = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![first.id()],
        2,
    );
    let seal_second_seal = seal_index(&kernel, DOMAIN, vec![second.id()]);
    let seal_second = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![second.id()],
        3,
    );
    let selected = apply_sealed_domain(&mut kernel, &seal_first, &seal_first_seal);
    apply_sealed_domain(&mut kernel, &seal_second, &seal_second_seal);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().status(),
        ControlStatus::Fork
    );
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let recovery = recovery(&kernel, &alice, selected, &fresh, 4);
    kernel.recover_domain(&recovery).unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    for fact in [&init, &first, &second] {
        assert!(authority.is_confirmed(fact.id()));
    }
    assert_eq!(
        kernel.work_disposition(&caller_work, first.id()),
        Ok(WorkDisposition::Confirmed)
    );
    assert_eq!(
        kernel.work_disposition(&caller_work, second.id()),
        Ok(WorkDisposition::ConfirmedBranch)
    );
    assert_eq!(kernel.work(&caller_work, second.id()).unwrap(), &second);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [init.id(), first.id()]
    );
    assert_eq!(
        kernel.read_fact(&reader, second.id()),
        Err(RuleError::ClosedPhase)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn administrator_signature_cannot_absolve_bad_authorship_causality_or_binding() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let init = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&init).unwrap();
    let version = file(&kernel, &alice, vec![init.id()], 2);
    kernel.retain_history_candidate(&version).unwrap();
    for field in 0..3 {
        if field == 0 {
            let mut forged = version.original().clone();
            forged.encrypted.header.context.profile = ProtocolProfileId::from_bytes([1; 32]);
            assert!(open_fact(&kernel, &alice, forged).is_err());
            continue;
        }
        let mut invalid = version.body().clone();
        match field {
            0 => invalid.profile = ProtocolProfileId::from_bytes([1; 32]),
            1 => invalid.resource = ResourceId::from_bytes([1; 32]),
            _ => invalid.author = bob.reference(&kernel),
        }
        let forged = if field == 2 {
            seal_fact(&kernel, &alice, invalid, &bob.device)
        } else {
            seal_fact(&kernel, &alice, invalid, &alice.device)
        };
        assert!(kernel.retain_history_candidate(&forged).is_err());
    }
    let no_closure = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![version.id()],
        1,
    );
    let id = kernel.observe_domain(DOMAIN, &no_closure).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, id, &seal_facts(&[&version])),
        Err(RuleError::NonClosedSeal)
    );
    assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(version.id()));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_can_close_an_unfinishable_control_without_undoing_its_deny_barrier() {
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
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let caller = alice.caller(&kernel);
    let caller_work = kernel.open_local_work(&caller).unwrap();
    let init = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&init).unwrap();
    let confirmed_seal = seal_index(&kernel, DOMAIN, vec![init.id()]);
    let confirmed = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![init.id()],
        2,
    );
    let base = apply_sealed_domain(&mut kernel, &confirmed, &confirmed_seal);
    let offline = file(&kernel, &alice, vec![init.id()], 2);
    kernel.preserve_work(&caller_work, &offline).unwrap();
    let remove = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        vec![offline.id()],
        3,
    );
    let pending = kernel.observe_domain(DOMAIN, &remove).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, pending, &seal_facts(&[&offline])),
        Err(RuleError::MissingFact(offline.id()))
    );
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let recovery = recovery(&kernel, &alice, base, &fresh, 4);
    kernel.recover_domain(&recovery).unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    assert_eq!(authority.can_read(bob.user), Err(RuleError::NotAuthorized));
    assert!(authority.is_confirmed(init.id()));
    assert!(!authority.is_confirmed(offline.id()));
    assert_eq!(
        kernel.work_disposition(&caller_work, offline.id()),
        Ok(WorkDisposition::NeedsRepublication)
    );
    assert_eq!(kernel.work(&caller_work, offline.id()).unwrap(), &offline);
    kernel.retain_history_candidate(&offline).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, pending, &seal_facts(&[&offline])),
        Err(RuleError::ClosedPhase)
    );
    assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(offline.id()));
}
