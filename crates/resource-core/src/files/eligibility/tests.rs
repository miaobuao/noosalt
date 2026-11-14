use resource_crypto::{ObjectBinding, ObjectKey};
use resource_types::cipher::CipherKind;
use resource_types::{
    AccessDomainId, CanonicalSet, DeviceId, DomainControlId, ObjectId, ProtocolProfileId,
    UserControlId, UserId,
};

use super::*;
use crate::authority::TestSealBasis;
use crate::files::history::ValidatedResourceFact;
use crate::files::{FileContentRef, FileVersion, ResourceFact, ResourceMetadata};
use crate::objects::ManifestDescriptor;
use crate::{DeviceRef, Subject};

fn template() -> ResourceFact {
    let domain = AccessDomainId::from_bytes([1; 32]);
    ResourceFact {
        domain,
        resource: ResourceId::from_bytes([2; 32]),
        profile: ProtocolProfileId::from_bytes([3; 32]),
        author: DeviceRef {
            subject: Subject {
                user: UserId::from_bytes([4; 32]),
                device: DeviceId::from_bytes([5; 32]),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([6; 32])),
        },
        policy: policy(0),
        parents: CanonicalSet::new(vec![]),
        metadata: ResourceMetadata::File(FileVersion {
            content: FileContentRef::new(
                ManifestDescriptor::new(
                    ObjectBinding {
                        object_id: ObjectId::from_bytes([7; 32]),
                        domain_id: domain,
                        kind: CipherKind::ManifestBranch,
                        plaintext_length: 3,
                    },
                    ObjectKey::from_bytes([8; 32]),
                    0,
                    0,
                )
                .unwrap(),
            )
            .unwrap(),
            adopted_from: None,
        }),
    }
}

fn policy(phase: u8) -> DomainControlId {
    DomainControlId::from_object_id(ObjectId::from_bytes([phase; 32]))
}

// Synthetic already-validated metadata isolates query work from signatures,
// body availability and IO.
fn retain(
    history: &mut ResourceHistory,
    template: &ResourceFact,
    ordinal: u64,
    phase: u8,
    parents: &[FactId],
    genesis: Option<FactId>,
) -> FactId {
    let mut body = template.clone();
    body.policy = policy(phase);
    body.parents = CanonicalSet::new(parents.to_vec());
    let fact = crate::files::fact::test_support::query_fact(body, ordinal);
    let id = fact.id();
    history.retain(ValidatedResourceFact {
        fact,
        phase: u64::from(phase),
        genesis: genesis.unwrap_or(id),
        entry: None,
    });
    id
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
    let basis = evidence.basis();
    history.eligibility_visits.set(0);
    for _ in 0..100 {
        assert_eq!(history.qualify_file_version(selected, &basis), Ok(()));
    }
    assert_eq!(history.eligibility_visits.get(), 200);

    let sealed = BTreeSet::from([root, selected]);
    let evidence = TestSealBasis::new(
        template.domain,
        template.resource,
        policy(0),
        0,
        BTreeSet::from([policy(0)]),
        sealed,
    );
    let basis = evidence.basis();
    history.eligibility_visits.set(0);
    assert_eq!(history.qualify_file_version(selected, &basis), Ok(()));
    assert_eq!(history.eligibility_visits.get(), 1);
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
    let basis = || evidence.basis();
    let ordered = history.linear_history(template.resource, basis()).unwrap();
    assert_eq!(ordered.versions(), [root, legal]);
    for id in [root, excluded, legal, smuggled, descendant, competitor] {
        assert_eq!(
            history.qualify_file_version(id, &basis()).is_ok(),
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
        history.qualify_file_version(first_root, &evidence.basis()),
        Ok(())
    );
    assert_eq!(
        history.qualify_file_version(second_root, &evidence.basis()),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        history.ordered_history(second.resource, ResourceKind::File, evidence.basis()),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        history.validate_current_ancestry(history.fact(second_root).unwrap(), evidence.basis()),
        Err(RuleError::WrongScope)
    );
}
