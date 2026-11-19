use super::*;

const OTHER_RESOURCE: ResourceId = ResourceId::from_bytes([0xb1; 32]);

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_absence_preserves_the_confirmed_resource_baseline() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let first = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&first).unwrap();
    let index = seal_facts(&[&first]);
    let record = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &index,
        1,
    );
    let base = apply_sealed_domain(&mut kernel, &record, &index);
    let other = resource_fact(
        &kernel,
        &alice,
        OTHER_RESOURCE,
        vec![],
        first.body().metadata.clone(),
    );
    let index = seal_facts(&[&other]);
    let record = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &index,
        2,
    );
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    let checkpoint = kernel.control_checkpoint();
    let proof = index.prove(RESOURCE);
    assert!(proof.facts.as_slice().is_empty());
    assert_eq!(
        kernel.check_resource_seal_evidence(DOMAIN, control, RESOURCE, &proof, &[]),
        Ok(())
    );
    let validated = kernel
        .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
        .unwrap();
    assert_eq!(validated.base(), base);
    assert!(validated.additions().as_slice().is_empty());
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(first.id()));
    assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(other.id()));
    assert_eq!(
        kernel.finish_domain(DOMAIN, control, &index),
        Err(RuleError::MissingFact(other.id()))
    );
    assert_eq!(kernel.control_checkpoint(), checkpoint);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_validation_waits_for_its_trusted_base_and_closed_controls_cannot_reenter() {
    let alice = Actor::new(10);
    let (mut remote, manager) = setup(&[&alice]);
    let ready_base = remote.authority(DOMAIN).unwrap().current_control().unwrap();
    let first = file(&remote, &alice, vec![], 1);
    let next = file(&remote, &alice, vec![first.id()], 2);
    for fact in [&first, &next] {
        remote.retain_history_candidate(fact).unwrap();
    }
    let first_index = seal_facts(&[&first]);
    let first_record = domain_record_with_seal(
        &remote,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &first_index,
        1,
    );
    let first_control = apply_sealed_domain(&mut remote, &first_record, &first_index);
    let next_index = seal_facts(&[&next]);
    let next_record = domain_record_with_seal(
        &remote,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &next_index,
        2,
    );
    let (mut local, _) = setup(&[&alice]);
    assert_eq!(
        local.authority(DOMAIN).unwrap().current_control(),
        Ok(ready_base)
    );
    local.observe_domain(DOMAIN, &first_record).unwrap();
    let control = local.observe_domain(DOMAIN, &next_record).unwrap();
    let proof = next_index.prove(RESOURCE);
    let checkpoint = local.control_checkpoint();
    let boundaries = local
        .authority(DOMAIN)
        .unwrap()
        .seal_boundary_plan(control)
        .unwrap();
    assert_eq!(boundaries.domain(), DOMAIN);
    assert_eq!(boundaries.base(), ready_base);
    assert_eq!(boundaries.through(), control);
    assert_eq!(boundaries.controls(), &[first_control, control]);
    assert_eq!(
        local.missing_resource_seal_facts(DOMAIN, control, RESOURCE, &proof),
        Ok(CanonicalSet::new(vec![next.id()]))
    );
    assert_eq!(
        local.missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &[(control, proof.clone())]),
        Err(RuleError::WaitingSeal)
    );
    assert_eq!(local.retained_fact_count(), 0);
    assert_eq!(local.control_checkpoint(), checkpoint);
    assert_eq!(
        local.check_resource_seal_evidence(
            DOMAIN,
            control,
            RESOURCE,
            &proof,
            &[next.original().clone()],
        ),
        Ok(())
    );
    for fact in [&first, &next] {
        local.retain_history_candidate(fact).unwrap();
    }
    assert_eq!(
        local.missing_resource_seal_facts(DOMAIN, control, RESOURCE, &proof),
        Ok(CanonicalSet::new(vec![]))
    );
    assert_eq!(
        local
            .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
            .map(|_| ()),
        Err(RuleError::WaitingSeal)
    );
    local
        .finish_domain(DOMAIN, first_control, &first_index)
        .unwrap();
    let boundaries = local
        .authority(DOMAIN)
        .unwrap()
        .seal_boundary_plan(control)
        .unwrap();
    assert_eq!(boundaries.base(), first_control);
    assert_eq!(boundaries.controls(), &[control]);
    let checkpoint = local.control_checkpoint();
    assert!(
        local
            .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
            .is_ok()
    );
    assert_eq!(local.control_checkpoint(), checkpoint);
    assert!(!local.authority(DOMAIN).unwrap().is_confirmed(next.id()));

    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let restore = recovery(&local, &alice, first_control, &fresh, 3);
    local.recover_domain(&restore).unwrap();
    let checkpoint = local.control_checkpoint();
    assert_eq!(
        local.authority(DOMAIN).unwrap().seal_boundary_plan(control),
        Err(RuleError::ClosedPhase)
    );
    let boundaries = local
        .authority(DOMAIN)
        .unwrap()
        .seal_boundary_plan(restore.id())
        .unwrap();
    assert_eq!(boundaries.base(), restore.id());
    assert_eq!(boundaries.through(), restore.id());
    assert!(boundaries.controls().is_empty());
    assert_eq!(
        local.missing_resource_seal_facts(DOMAIN, control, RESOURCE, &proof),
        Err(RuleError::ClosedPhase)
    );
    assert_eq!(
        local.check_resource_seal_evidence(
            DOMAIN,
            control,
            RESOURCE,
            &proof,
            &[next.original().clone()],
        ),
        Err(RuleError::ClosedPhase)
    );
    assert_eq!(
        local
            .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
            .map(|_| ()),
        Err(RuleError::ClosedPhase)
    );
    assert_eq!(local.control_checkpoint(), checkpoint);
    assert_eq!(local.retained_fact_count(), 2);
    assert!(local.authority(DOMAIN).unwrap().is_confirmed(first.id()));
    assert!(!local.authority(DOMAIN).unwrap().is_confirmed(next.id()));
}
