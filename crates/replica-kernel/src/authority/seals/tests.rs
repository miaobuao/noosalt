use super::*;

fn control(value: u64) -> DomainControlId {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_be_bytes());
    DomainControlId::from_object_id(ObjectId::from_bytes(bytes))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn verified_confirmations_follow_selected_ancestry_and_do_not_grow_on_reconfirmation() {
    let domain = AccessDomainId::from_bytes([1; 32]);
    let resource = ResourceId::from_bytes([2; 32]);
    let other_resource = ResourceId::from_bytes([3; 32]);
    let common = FactId::from_object_id(ObjectId::from_bytes([4; 32]));
    let branch_only = FactId::from_object_id(ObjectId::from_bytes([5; 32]));
    let mut history = SelectedHistory::new(control(0));
    let mut confirmations = Confirmations::default();
    let proof = ValidatedSeal::synthetic(domain, control(0), BTreeMap::from([(common, resource)]));
    for sequence in 1..=4096 {
        let entry = history.successor(control(sequence - 1)).unwrap();
        history.insert(control(sequence), entry);
        confirmations.check(&proof).unwrap();
        confirmations.record(control(sequence), &proof, &history);
    }
    assert_eq!(confirmations.inner.facts.len(), 1);
    assert_eq!(confirmations.inner.facts[&common].controls.len(), 1);
    assert_eq!(
        confirmations.inner.by_resource.get(&resource),
        Some(&BTreeSet::from([common]))
    );

    let branch_proof = ValidatedSeal::synthetic(
        domain,
        control(0),
        BTreeMap::from([(branch_only, resource)]),
    );
    confirmations.record(control(4096), &branch_proof, &history);
    let sibling = history.successor(control(0)).unwrap();
    history.insert(control(4097), sibling);
    confirmations.record(control(4097), &proof, &history);
    assert_eq!(confirmations.inner.facts[&common].controls.len(), 2);
    assert_eq!(
        confirmations.inner.by_resource.get(&resource),
        Some(&BTreeSet::from([common, branch_only]))
    );
    let recovered = history.successor(control(4097)).unwrap();
    history.insert(control(4098), recovered);
    let policies = PersistentSet::new();
    let groups = PersistentMap::new();
    let basis = |policy| DomainSealBasis {
        domain,
        policy,
        phase: 1,
        policies: &policies,
        groups: &groups,
        confirmations: &confirmations,
        history: &history,
    };
    for policy in [control(4096), control(4097), control(4098)] {
        let resource_basis = basis(policy).for_resource(resource);
        assert!(resource_basis.is_confirmed(&common));
        assert_eq!(
            resource_basis.is_confirmed(&branch_only),
            policy == control(4096)
        );
        assert!(
            !basis(policy)
                .for_resource(other_resource)
                .is_confirmed(&common)
        );
    }
    assert!(
        !basis(control(0))
            .for_resource(resource)
            .is_confirmed(&common)
    );
    assert!(confirmations.contains(branch_only));

    let conflicting = ValidatedSeal::synthetic(
        domain,
        control(0),
        BTreeMap::from([(common, other_resource)]),
    );
    assert_eq!(
        confirmations.check(&conflicting),
        Err(RuleError::InvalidResourceMetadata)
    );
}
