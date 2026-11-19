use super::*;
use crate::authority::TestSealBasis;
use crate::files::history::test_support::{policy, retain, template};

fn all_current(_: crate::Subject) -> bool {
    true
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn known_version_qualification_checks_two_facts_not_ten_thousand_unrelated_versions() {
    let mut history = ResourceHistory::default();
    let template = template();
    let root = retain(&mut history, &template, 0, 0, &[], None);
    let mut selected = root;
    for ordinal in 1..=10_000 {
        selected = retain(&mut history, &template, ordinal, 0, &[root], Some(root));
    }
    assert_eq!(history.fact_count(), 10_001);
    assert_eq!(
        history
            .causal_past(&protocol_types::CanonicalSet::new(vec![selected]))
            .unwrap(),
        BTreeSet::from([root, selected])
    );
    let sealed = BTreeSet::from([root]);
    let policies = BTreeSet::from([policy(0)]);
    let evidence = TestSealBasis::new(
        template.domain,
        template.resource,
        policy(0),
        0,
        policies,
        sealed,
    );
    let author_visits = std::cell::Cell::new(0);
    let current_author = |_| {
        author_visits.set(author_visits.get() + 1);
        true
    };
    let basis = ResourceHistoryBasis::settled(evidence.basis(), &current_author);
    history.eligibility_visits.set(0);
    for _ in 0..100 {
        assert_eq!(
            history.qualify_resource_fact(selected, &basis).map(|_| ()),
            Ok(())
        );
    }
    assert_eq!(history.eligibility_visits.get(), 200);
    assert_eq!(author_visits.get(), 100);

    let sealed = BTreeSet::from([root, selected]);
    let evidence = TestSealBasis::new(
        template.domain,
        template.resource,
        policy(0),
        0,
        BTreeSet::from([policy(0)]),
        sealed,
    );
    let basis = ResourceHistoryBasis::settled(evidence.basis(), &current_author);
    history.eligibility_visits.set(0);
    author_visits.set(0);
    assert_eq!(
        history.qualify_resource_fact(selected, &basis).map(|_| ()),
        Ok(())
    );
    assert_eq!(history.eligibility_visits.get(), 1);
    assert_eq!(author_visits.get(), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn full_causal_export_handles_deep_shared_ancestry_without_recursion() {
    let mut history = ResourceHistory::default();
    let template = template();
    let root = retain(&mut history, &template, 0, 0, &[], None);
    let mut tip = root;
    let mut expected = BTreeSet::from([root]);
    for ordinal in 1..=10_000 {
        tip = retain(
            &mut history,
            &template,
            ordinal,
            0,
            &[root, tip],
            Some(root),
        );
        expected.insert(tip);
    }
    assert_eq!(
        history
            .causal_past(&protocol_types::CanonicalSet::new(vec![tip]))
            .unwrap(),
        expected
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_qualification_and_ordering_share_phase_genesis_and_causal_closure_rules() {
    let mut history = ResourceHistory::default();
    let template = template();
    let root = retain(&mut history, &template, 0, 0, &[], None);
    let excluded = retain(&mut history, &template, 1, 0, &[root], Some(root));
    let legal = retain(&mut history, &template, 2, 1, &[root], Some(root));
    let smuggled = retain(&mut history, &template, 3, 1, &[excluded], Some(root));
    let descendant = retain(&mut history, &template, 4, 1, &[smuggled], Some(root));
    let competitor = retain(&mut history, &template, 5, 1, &[], None);
    let sealed = BTreeSet::from([root]);
    let policies = BTreeSet::from([policy(1)]);
    let evidence = TestSealBasis::new(
        template.domain,
        template.resource,
        policy(1),
        1,
        policies,
        sealed,
    );
    let basis = || ResourceHistoryBasis::settled(evidence.basis(), &all_current);
    let ordered = history.linear_history(template.resource, basis()).unwrap();
    assert_eq!(ordered.versions(), [root, legal]);
    for id in [root, excluded, legal, smuggled, descendant, competitor] {
        assert_eq!(
            history.qualify_resource_fact(id, &basis()).is_ok(),
            ordered.versions().contains(&id)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_verified_resource_basis_cannot_qualify_another_resource_in_the_same_phase() {
    let mut history = ResourceHistory::default();
    let first = template();
    let mut second = first.clone();
    second.resource = ResourceId::from_bytes([9; 32]);
    let first_root = retain(&mut history, &first, 0, 0, &[], None);
    let second_root = retain(&mut history, &second, 1, 0, &[], None);
    let evidence = TestSealBasis::new(
        first.domain,
        first.resource,
        policy(0),
        0,
        BTreeSet::from([policy(0)]),
        BTreeSet::from([first_root]),
    );
    assert_eq!(
        history
            .qualify_resource_fact(
                first_root,
                &ResourceHistoryBasis::settled(evidence.basis(), &all_current)
            )
            .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        history.qualify_resource_fact(
            second_root,
            &ResourceHistoryBasis::settled(evidence.basis(), &all_current)
        ),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        history.ordered_history(
            second.resource,
            ResourceKind::File,
            ResourceHistoryBasis::settled(evidence.basis(), &all_current)
        ),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        history.validate_current_ancestry(
            history.fact(second_root).unwrap(),
            ResourceHistoryBasis::settled(evidence.basis(), &all_current)
        ),
        Err(RuleError::WrongScope)
    );
}
