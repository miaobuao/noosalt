use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use replica_kernel::authority::DomainProposal;

use super::*;

const OTHER_RESOURCE: ResourceId = ResourceId::from_bytes([0xb1; 32]);

fn successor(
    previous: &ControlRecord<DomainProposal>,
    actor: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: &HistorySealIndex,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let mut request = previous.request.body.clone();
    request.predecessor = DomainControlId::from_object_id(previous.object_id());
    request.nonce = IntentNonce::from_bytes([nonce; 32]);
    request.action = DomainProposal {
        change,
        seal: seal.commitment(),
    };
    ControlRecord::sign(
        SignedRequest::sign(request, &actor.device).unwrap(),
        previous.host,
        manager,
    )
    .unwrap()
}

fn chain_result(
    kernel: &Kernel,
    proofs: &[(DomainControlId, ResourceSealProof)],
) -> Result<(), RuleError> {
    kernel
        .validate_resource_seal_chain(DOMAIN, RESOURCE, proofs)
        .map(|_| ())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_chains_require_every_exact_control_including_absence_and_reject_branch_splicing() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let anchor = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let root = file(&kernel, &alice, vec![], 1);
    let next = file(&kernel, &alice, vec![root.id()], 2);
    let other = resource_fact(
        &kernel,
        &alice,
        OTHER_RESOURCE,
        vec![],
        root.body().metadata.clone(),
    );
    for fact in [&root, &next] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let indexes = [
        seal_facts(&[&root]),
        seal_facts(&[&other]),
        seal_facts(&[&next]),
    ];
    let first = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &indexes[0],
        1,
    );
    let absent = successor(&first, &alice, &manager, DomainChange::Seal, &indexes[1], 2);
    let last = successor(
        &absent,
        &alice,
        &manager,
        DomainChange::Seal,
        &indexes[2],
        3,
    );
    let proofs: Vec<_> = [&first, &absent, &last]
        .into_iter()
        .zip(&indexes)
        .map(|(record, index)| {
            let id = kernel.observe_domain(DOMAIN, record).unwrap();
            (id, index.prove(RESOURCE))
        })
        .collect();
    assert!(proofs[1].1.facts.as_slice().is_empty());
    let checkpoint = kernel.control_checkpoint();
    let validated = kernel
        .validate_resource_seal_chain(DOMAIN, RESOURCE, &proofs)
        .unwrap();
    assert_eq!(validated.domain(), DOMAIN);
    assert_eq!(validated.resource(), RESOURCE);
    assert_eq!(validated.base(), anchor);
    assert_eq!(validated.through(), proofs[2].0);
    assert!(std::ptr::eq(validated.proofs(), proofs.as_slice()));
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    for fact in [&root, &next, &other] {
        assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(fact.id()));
    }

    for indexes in [vec![], vec![0, 2], vec![0, 1, 1], vec![0, 2, 1]] {
        let substituted: Vec<_> = indexes.into_iter().map(|i| proofs[i].clone()).collect();
        assert_eq!(
            chain_result(&kernel, &substituted),
            Err(RuleError::NonClosedSeal)
        );
    }
    assert_eq!(
        chain_result(&kernel, &proofs[1..]),
        Err(RuleError::WaitingSeal)
    );
    let mut substituted = proofs.clone();
    substituted[1].1 = indexes[0].prove(RESOURCE);
    assert_eq!(
        chain_result(&kernel, &substituted),
        Err(RuleError::NonClosedSeal)
    );
    substituted[1].1 = indexes[1].prove(OTHER_RESOURCE);
    assert_eq!(
        chain_result(&kernel, &substituted),
        Err(RuleError::WrongScope)
    );
    let unknown = DomainControlId::from_object_id(ObjectId::from_bytes([0xfe; 32]));
    substituted[0].0 = unknown;
    assert_eq!(
        chain_result(&kernel, &substituted),
        Err(RuleError::MissingControl(unknown.object_id()))
    );
    assert_eq!(kernel.control_checkpoint(), checkpoint);

    let sibling = successor(&first, &alice, &manager, DomainChange::Seal, &indexes[1], 4);
    let sibling_id = kernel.observe_domain(DOMAIN, &sibling).unwrap();
    let checkpoint = kernel.control_checkpoint();
    let spliced = [
        proofs[0].clone(),
        (sibling_id, proofs[1].1.clone()),
        proofs[2].clone(),
    ];
    assert_eq!(
        chain_result(&kernel, &spliced),
        Err(RuleError::NonClosedSeal)
    );
    // Metadata evidence for a retained fork is not current service access.
    assert_eq!(chain_result(&kernel, &proofs), Ok(()));
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().status(),
        ControlStatus::Fork
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_chains_exempt_only_previously_validated_facts_from_closed_phase_checks() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for include_late in [false, true] {
        let (mut kernel, manager) = setup(&[&alice, &bob]);
        let root = file(&kernel, &alice, vec![], 1);
        let late = file(&kernel, &alice, vec![root.id()], 2);
        for fact in [&root, &late] {
            kernel.retain_history_candidate(fact).unwrap();
        }
        let first_index = seal_facts(&[&root]);
        let last_index = if include_late {
            seal_facts(&[&root, &late])
        } else {
            first_index.clone()
        };
        let first = domain_record_with_seal(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.user,
                role: Some(Role::Viewer),
            },
            &first_index,
            1,
        );
        let last = successor(
            &first,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.user,
                role: Some(Role::Editor),
            },
            &last_index,
            2,
        );
        let proofs = [
            (
                kernel.observe_domain(DOMAIN, &first).unwrap(),
                first_index.prove(RESOURCE),
            ),
            (
                kernel.observe_domain(DOMAIN, &last).unwrap(),
                last_index.prove(RESOURCE),
            ),
        ];
        let checkpoint = kernel.control_checkpoint();
        let expected = if include_late {
            Err(RuleError::ClosedPhase)
        } else {
            Ok(())
        };
        assert_eq!(chain_result(&kernel, &proofs), expected);
        assert_eq!(kernel.control_checkpoint(), checkpoint);
        let authority = kernel.authority(DOMAIN).unwrap();
        assert!(!authority.is_confirmed(root.id()));
        assert!(!authority.is_confirmed(late.id()));
        assert_eq!(authority.can_read(bob.user), Err(RuleError::NotAuthorized));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_chains_cannot_hide_conflicting_genesis_or_unvalidated_causal_parents() {
    let alice = Actor::new(10);
    for missing_parent in [false, true] {
        let (mut kernel, manager) = setup(&[&alice]);
        let root = file(&kernel, &alice, vec![], 1);
        let invalid = file(
            &kernel,
            &alice,
            if missing_parent {
                vec![root.id()]
            } else {
                vec![]
            },
            2,
        );
        for fact in [&root, &invalid] {
            kernel.retain_history_candidate(fact).unwrap();
        }
        let first_index = seal_facts(&[if missing_parent { &invalid } else { &root }]);
        let second_index = seal_facts(&[&invalid]);
        let first = domain_record_with_seal(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::Seal,
            &first_index,
            1,
        );
        let second = successor(
            &first,
            &alice,
            &manager,
            DomainChange::Seal,
            &second_index,
            2,
        );
        let proofs = [
            (
                kernel.observe_domain(DOMAIN, &first).unwrap(),
                first_index.prove(RESOURCE),
            ),
            (
                kernel.observe_domain(DOMAIN, &second).unwrap(),
                second_index.prove(RESOURCE),
            ),
        ];
        let checkpoint = kernel.control_checkpoint();
        let expected = if missing_parent {
            RuleError::NonClosedSeal
        } else {
            RuleError::InvalidResourceMetadata
        };
        assert_eq!(chain_result(&kernel, &proofs), Err(expected));
        assert_eq!(kernel.control_checkpoint(), checkpoint);
        assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(root.id()));
        assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(invalid.id()));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_chains_reanchor_at_completed_boundaries_and_recovery_cannot_reuse_abandoned_steps() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let root = file(&kernel, &alice, vec![], 1);
    let next = file(&kernel, &alice, vec![root.id()], 2);
    let first_index = seal_facts(&[&root]);
    let second_index = seal_facts(&[&next]);
    for fact in [&root, &next] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let first = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &first_index,
        1,
    );
    let second = successor(
        &first,
        &alice,
        &manager,
        DomainChange::Seal,
        &second_index,
        2,
    );
    let proofs = [
        (
            kernel.observe_domain(DOMAIN, &first).unwrap(),
            first_index.prove(RESOURCE),
        ),
        (
            kernel.observe_domain(DOMAIN, &second).unwrap(),
            second_index.prove(RESOURCE),
        ),
    ];
    assert_eq!(chain_result(&kernel, &proofs), Ok(()));
    kernel
        .finish_domain(DOMAIN, proofs[0].0, &first_index)
        .unwrap();
    assert_eq!(chain_result(&kernel, &proofs), Err(RuleError::ClosedPhase));
    assert_eq!(
        kernel
            .validate_resource_seal_chain(DOMAIN, RESOURCE, &proofs[1..])
            .unwrap()
            .base(),
        proofs[0].0
    );

    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let restore = recovery(&kernel, &alice, proofs[0].0, &fresh, 3);
    let recovered = kernel.recover_domain(&restore).unwrap();
    let checkpoint = kernel.control_checkpoint();
    assert_eq!(
        chain_result(&kernel, &proofs[1..]),
        Err(RuleError::ClosedPhase)
    );
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(kernel.retained_fact_count(), 2);
    assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(root.id()));
    assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(next.id()));

    let bob = Actor::new(30);
    kernel.add_identity(bob.identity()).unwrap();
    let new_index = HistorySealIndex::empty(DOMAIN);
    let record = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &fresh,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        &new_index,
        4,
    );
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    let proofs = [(control, new_index.prove(RESOURCE))];
    assert_eq!(
        kernel
            .validate_resource_seal_chain(DOMAIN, RESOURCE, &proofs)
            .unwrap()
            .base(),
        recovered
    );
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(bob.user),
        Err(RuleError::NotAuthorized)
    );
}
