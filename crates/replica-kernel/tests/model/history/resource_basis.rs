use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn missing_resource_metadata_and_discarded_fork_confirmations_never_enter_a_trusted_baseline() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let other = ResourceId::from_bytes([0xb1; 32]);
    let first = file(&kernel, &alice, vec![], 1);
    let mut other_body = first.body().clone();
    other_body.resource = other;
    let second = seal_fact(&kernel, &alice, other_body, &alice.device);
    kernel.retain_history_candidate(&first).unwrap();
    let common_seal = seal_facts(&[&first, &second]);
    let common = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &common_seal,
        1,
    );
    let common = kernel.observe_domain(DOMAIN, &common).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, common, &common_seal),
        Err(RuleError::MissingFact(second.id()))
    );
    for (resource, fact) in [(RESOURCE, first.id()), (other, second.id())] {
        let authority = kernel.authority(DOMAIN).unwrap();
        assert!(!authority.is_confirmed(fact));
        assert!(matches!(
            authority.seal_basis(common, resource),
            Err(RuleError::WaitingSeal)
        ));
    }
    kernel.retain_history_candidate(&second).unwrap();
    kernel.finish_domain(DOMAIN, common, &common_seal).unwrap();

    let first_next = file(&kernel, &alice, vec![first.id()], 2);
    let mut other_body = first_next.body().clone();
    other_body.resource = other;
    other_body.parents = CanonicalSet::new(vec![second.id()]);
    let second_next = seal_fact(&kernel, &alice, other_body, &alice.device);
    for fact in [&first_next, &second_next] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let left_seal = seal_index(&kernel, DOMAIN, vec![first_next.id()].clone());
    let left = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![first_next.id()],
        2,
    );
    let right_seal = seal_index(&kernel, DOMAIN, vec![second_next.id()].clone());
    let right = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![second_next.id()],
        3,
    );
    let selected = apply_sealed_domain(&mut kernel, &left, &left_seal);
    apply_sealed_domain(&mut kernel, &right, &right_seal);
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let recovery = recovery(&kernel, &alice, selected, &fresh, 4);
    kernel.recover_domain(&recovery).unwrap();

    let caller = alice.caller(&kernel);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let other_reader = kernel.open_read(&caller, DOMAIN, other, &[]).unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [first.id(), first_next.id()]
    );
    assert_eq!(
        kernel.file_history(&other_reader).unwrap().versions(),
        [second.id()]
    );
    assert!(
        kernel
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(second_next.id())
    );
    assert_eq!(
        kernel.read_fact(&other_reader, second_next.id()),
        Err(RuleError::ClosedPhase)
    );
    assert!(matches!(
        kernel.open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: ResourceRef {
                    domain: DOMAIN,
                    resource: other
                },
                version: second_next.id(),
                proofs: &[]
            }
        ),
        Err(RuleError::ClosedPhase)
    ));

    make_ready(&mut kernel, &alice, &fresh, vec![]);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let other_reader = kernel.open_read(&caller, DOMAIN, other, &[]).unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [first.id(), first_next.id()]
    );
    assert_eq!(
        kernel.file_history(&other_reader).unwrap().versions(),
        [second.id()]
    );
}
