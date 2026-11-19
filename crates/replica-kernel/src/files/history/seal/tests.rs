use std::collections::BTreeSet;

use super::*;
use crate::authority::TestSealBasis;
use crate::files::history::test_support::{policy, retain, template};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_seal_validation_visits_only_additions_not_unrelated_resources() {
    let mut history = ResourceHistory::default();
    let template = template();
    let root = retain(&mut history, &template, 0, 0, &[], None);
    let next = retain(&mut history, &template, 1, 0, &[root], Some(root));
    for ordinal in 1..=10_000_u64 {
        let mut unrelated = template.clone();
        let mut resource = [0; 32];
        resource[..8].copy_from_slice(&ordinal.to_be_bytes());
        unrelated.resource = ResourceId::from_bytes(resource);
        retain(&mut history, &unrelated, ordinal + 1, 0, &[], None);
    }
    assert_eq!(history.fact_count(), 10_002);
    let evidence = TestSealBasis::new(
        template.domain,
        template.resource,
        policy(0),
        0,
        BTreeSet::from([policy(0)]),
        BTreeSet::from([root]),
    );
    let additions = CanonicalSet::new(vec![next]);
    history.seal_visits.set(0);
    for _ in 0..100 {
        let validated = history
            .validate_resource_seal(evidence.basis(), &additions)
            .unwrap();
        assert_eq!(validated.domain(), template.domain);
        assert_eq!(validated.resource(), template.resource);
        assert_eq!(validated.base(), policy(0));
        assert_eq!(validated.additions(), &additions);
    }
    assert_eq!(history.seal_visits.get(), 100);
    let empty = CanonicalSet::new(vec![]);
    assert!(
        history
            .validate_resource_seal(evidence.basis(), &empty)
            .is_ok()
    );
    assert_eq!(history.seal_visits.get(), 100);

    // Synthetic authenticated scopes isolate metadata work from tree hashing.
    // A longer path adds only its own facts, not the unrelated resource index.
    let mut parent = next;
    let mut proofs = vec![];
    for ordinal in 0..128 {
        if ordinal != 0 {
            parent = retain(
                &mut history,
                &template,
                20_000 + ordinal,
                0,
                &[parent],
                Some(root),
            );
        }
        proofs.push((
            policy(u8::try_from(ordinal).unwrap()),
            ResourceSealProof {
                resource: template.resource,
                facts: CanonicalSet::new(vec![parent]),
                siblings: vec![],
            },
        ));
    }
    proofs.insert(
        64,
        (
            policy(128),
            ResourceSealProof {
                resource: template.resource,
                facts: CanonicalSet::new(vec![]),
                siblings: vec![],
            },
        ),
    );
    history.seal_visits.set(0);
    let receipt = history
        .validate_resource_seal_chain(evidence.path(&proofs))
        .unwrap();
    assert_eq!(receipt.proofs().len(), 129);
    assert_eq!(history.seal_visits.get(), 128);
}
