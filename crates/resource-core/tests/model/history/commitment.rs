use std::collections::BTreeMap;

use resource_types::codec::WireValue;
use resource_types::seal::HistorySealIndex;

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_proofs_authenticate_claims_without_completing_other_resources_or_membership() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let first = file(&kernel, &alice, vec![], 1);
    let next = file(&kernel, &alice, vec![first.id()], 2);
    let other = resource_fact(
        &kernel,
        &alice,
        ResourceId::from_bytes([0xb1; 32]),
        vec![],
        first.body().metadata.clone(),
    );
    let additions = seal_facts(&[&first, &next, &other]);
    let record = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        &additions,
        1,
    );
    assert_eq!(
        record.request.body.action.seal.to_canonical_bytes().len(),
        36
    );
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    let checkpoint = kernel.control_checkpoint();
    for resource in [RESOURCE, ResourceId::from_bytes([0xff; 32])] {
        assert_eq!(
            additions
                .prove(resource)
                .verify(DOMAIN, additions.commitment()),
            Ok(())
        );
    }
    for fact in [&first, &next] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let proof = additions.prove(RESOURCE);
    let validated = kernel
        .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
        .unwrap();
    assert_eq!(validated.domain(), DOMAIN);
    assert_eq!(validated.base(), record.request.body.predecessor);
    assert_eq!(validated.resource(), RESOURCE);
    assert_eq!(validated.additions(), &proof.facts);
    assert_eq!(
        kernel.check_resource_seal_evidence(
            DOMAIN,
            control,
            RESOURCE,
            &proof,
            &[first.original().clone(), next.original().clone()],
        ),
        Ok(())
    );
    let other_resource = other.body().resource;
    assert_eq!(
        kernel
            .validate_resource_seal(
                DOMAIN,
                control,
                other_resource,
                &additions.prove(other_resource)
            )
            .map(|_| ()),
        Err(RuleError::MissingFact(other.id()))
    );
    assert_eq!(
        kernel
            .validate_resource_seal(DOMAIN, control, other_resource, &proof)
            .map(|_| ()),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        kernel.finish_domain(DOMAIN, control, &additions),
        Err(RuleError::MissingFact(other.id()))
    );
    assert_eq!(
        kernel.check_domain_completion_evidence(
            DOMAIN,
            control,
            &[first.original().clone(), next.original().clone()],
        ),
        Err(RuleError::NonClosedSeal)
    );
    assert_eq!(
        kernel.check_domain_completion_evidence(
            DOMAIN,
            control,
            &[
                first.original().clone(),
                next.original().clone(),
                other.original().clone(),
                first.original().clone(),
            ],
        ),
        Err(RuleError::NonClosedSeal)
    );
    let other_domain = AccessDomainId::from_bytes([0xa1; 32]);
    for substituted in [
        HistorySealIndex::empty(DOMAIN),
        seal_facts(&[&first, &next]),
        HistorySealIndex::new(other_domain, additions.claims().clone()).unwrap(),
    ] {
        assert_eq!(
            kernel.finish_domain(DOMAIN, control, &substituted),
            Err(RuleError::NonClosedSeal)
        );
    }
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    let authority = kernel.authority(DOMAIN).unwrap();
    assert_eq!(authority.can_read(bob.user), Err(RuleError::NotAuthorized));
    assert_eq!(authority.status(), ControlStatus::WaitingSeal);
    for fact in [&first, &next, &other] {
        assert!(!authority.is_confirmed(fact.id()));
    }

    kernel.retain_history_candidate(&other).unwrap();
    let completion = kernel
        .plan_domain_completion(DOMAIN, control, &additions)
        .unwrap();
    let ControlTransition::FinishDomain { facts, .. } = &completion else {
        unreachable!()
    };
    assert_eq!(facts.len(), 3);
    assert_eq!(
        kernel.check_domain_completion_evidence(DOMAIN, control, facts),
        Ok(additions)
    );
    let position = |id| facts.iter().position(|fact| fact.id() == id).unwrap();
    assert!(position(first.id()) < position(next.id()));
    kernel.apply_control(&completion).unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    assert_eq!(authority.status(), ControlStatus::Ready);
    assert_eq!(authority.can_read(bob.user), Ok(()));
    for fact in [&first, &next, &other] {
        assert!(authority.is_confirmed(fact.id()));
    }
    assert_eq!(
        kernel
            .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
            .map(|_| ()),
        Err(RuleError::ClosedPhase)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn valid_signed_roots_cannot_launder_resource_substitution_duplicates_or_missing_ancestry() {
    let alice = Actor::new(10);
    for invalid in 0..3 {
        let (mut kernel, manager) = setup(&[&alice]);
        let first = file(&kernel, &alice, vec![], 1);
        let next = file(&kernel, &alice, vec![first.id()], 2);
        let other_resource = ResourceId::from_bytes([0xb1; 32]);
        let other = resource_fact(
            &kernel,
            &alice,
            other_resource,
            vec![],
            first.body().metadata.clone(),
        );
        for fact in [&first, &next, &other] {
            kernel.retain_history_candidate(fact).unwrap();
        }
        let (claims, error) = match invalid {
            0 => (
                BTreeMap::from([(RESOURCE, CanonicalSet::new(vec![first.id(), other.id()]))]),
                RuleError::WrongScope,
            ),
            1 => (
                BTreeMap::from([
                    (RESOURCE, CanonicalSet::new(vec![first.id()])),
                    (other_resource, CanonicalSet::new(vec![first.id()])),
                ]),
                RuleError::NonClosedSeal,
            ),
            _ => (
                BTreeMap::from([(RESOURCE, CanonicalSet::new(vec![next.id()]))]),
                RuleError::NonClosedSeal,
            ),
        };
        let additions = HistorySealIndex::new(DOMAIN, claims).unwrap();
        let record = domain_record_with_seal(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::Seal,
            &additions,
            1,
        );
        let control = kernel.observe_domain(DOMAIN, &record).unwrap();
        assert_eq!(
            additions
                .prove(RESOURCE)
                .verify(DOMAIN, additions.commitment()),
            Ok(())
        );
        let checkpoint = kernel.control_checkpoint();
        let expected_local = if invalid == 1 {
            Ok(())
        } else {
            Err(error.clone())
        };
        assert_eq!(
            kernel
                .validate_resource_seal(DOMAIN, control, RESOURCE, &additions.prove(RESOURCE))
                .map(|_| ()),
            expected_local
        );
        assert_eq!(
            kernel.finish_domain(DOMAIN, control, &additions),
            Err(error)
        );
        assert_eq!(kernel.control_checkpoint(), checkpoint);
        for fact in [&first, &next, &other] {
            assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(fact.id()));
        }
    }
}
