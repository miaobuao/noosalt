use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_policy_evidence_validates_authors_and_metadata_without_completing_service() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut remote, manager) = setup(&[&alice, &bob]);
    let initial = rotate(&mut remote, &alice, &manager, 1);
    let owner_fact = file(&remote, &alice, vec![], 1);
    remote.retain_history_candidate(&owner_fact).unwrap();
    let member = append(
        &mut remote,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![owner_fact.id()],
        2,
    );
    let current = rotate(&mut remote, &alice, &manager, 3);
    let member_fact = file(&remote, &bob, vec![owner_fact.id()], 2);
    let mut invalid_body = member_fact.body().clone();
    invalid_body.resource = ResourceId::from_bytes([0xb1; 32]);
    let invalid = seal_fact(&remote, &bob, invalid_body, &bob.device);

    let (mut local, _) = setup(&[&alice, &bob]);
    for record in [&initial, &member, &current] {
        local.observe_domain(DOMAIN, record).unwrap();
    }
    let checkpoint = local.control_checkpoint();
    for fact in [&owner_fact, &member_fact] {
        let evidence = local
            .historical_fact_evidence(&fact.original().encrypted.header.context)
            .unwrap();
        assert_eq!(
            evidence.source(),
            remote
                .historical_phase_secret_source(DOMAIN, fact.body().policy)
                .unwrap()
        );
        assert!(matches!(
            local.historical_phase_secret_source(DOMAIN, fact.body().policy),
            Err(RuleError::WaitingSeal)
        ));
        local.retain_history_candidate(fact).unwrap();
        assert!(!local.authority(DOMAIN).unwrap().is_confirmed(fact.id()));
    }
    assert_eq!(local.control_checkpoint(), checkpoint);
    assert_eq!(
        local.retain_history_candidate(&invalid),
        Err(RuleError::InvalidResourceMetadata)
    );
    let mut wrong_profile = member_fact.original().encrypted.header.context.clone();
    wrong_profile.profile = ProtocolProfileId::from_bytes([0xff; 32]);
    assert!(matches!(
        local.historical_fact_evidence(&wrong_profile),
        Err(RuleError::WrongScope)
    ));
    let mut wrong_author = owner_fact.original().encrypted.header.context.clone();
    wrong_author.author = bob.reference(&local);
    assert!(matches!(
        local.historical_fact_evidence(&wrong_author),
        Err(RuleError::NotAuthorized)
    ));

    let caller = alice.caller(&local);
    let reader = local.open_read(&caller, DOMAIN, RESOURCE).unwrap();
    assert_eq!(
        local.read_fact(&reader, member_fact.id()),
        Err(RuleError::WaitingSeal)
    );
    assert!(matches!(
        local.file_history(&reader),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        local.open_key_publication(&caller, DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    let caller = bob.caller(&local);
    assert!(matches!(
        local.open_read(&caller, DOMAIN, RESOURCE),
        Err(RuleError::NotAuthorized)
    ));
    assert!(matches!(
        local.prepare_admission(&caller, &member_fact),
        Err(RuleError::WaitingSeal)
    ));
    let current = DomainControlId::from_object_id(current.object_id());
    assert_eq!(
        local.finish_domain(
            DOMAIN,
            current,
            &resource_types::seal::HistorySealIndex::empty(DOMAIN)
        ),
        Err(RuleError::WaitingSeal)
    );

    let initial = DomainControlId::from_object_id(initial.object_id());
    local
        .finish_domain(
            DOMAIN,
            initial,
            &resource_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(100)).unwrap();
    let restore = recovery(&local, &alice, initial, &fresh, 5);
    local.recover_domain(&restore).unwrap();
    assert!(matches!(
        local.historical_fact_evidence(&member_fact.original().encrypted.header.context),
        Err(RuleError::ClosedPhase)
    ));
    assert_eq!(
        local.retain_history_candidate(&member_fact),
        Err(RuleError::ClosedPhase)
    );
    assert!(
        local
            .historical_fact_evidence(&owner_fact.original().encrypted.header.context)
            .is_ok()
    );
    assert_eq!(local.retained_fact_count(), 2);
    assert!(
        !local
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(member_fact.id())
    );
}
