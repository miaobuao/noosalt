use resource_core::authority::{DomainChange, DomainGenesis, Role};
use resource_core::identity::{DeviceChanges, DeviceRegistration};
use resource_core::*;
use resource_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, HpkeReceivingKey, ManagementSigningKey,
    RecoveryMaterialBinding,
};
use resource_types::control::ControlScope;
use resource_types::seal::HistorySealIndex;
use resource_types::*;

#[allow(dead_code)]
#[path = "model/support.rs"]
mod support;
use support::*;

fn index_key() -> DomainIndexKey {
    DomainIndexKey::from_bytes(DOMAIN, [0x31; 32])
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_historical_verification_rejects_closed_phase_seal_smuggling_conflicting_genesis_and_extra_controls()
 {
    let alice = Actor::new(10);
    let carol = Actor::new(40);
    let mut entropy = Entropy(0x50);

    let mut kernel = Kernel::new(&mut entropy).unwrap();
    kernel.add_identity(alice.identity()).unwrap();
    kernel.add_identity(carol.identity()).unwrap();

    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let domain_genesis = DomainGenesis::sign(
        DOMAIN,
        alice.reference(&kernel),
        Appointment::new(0, alice.subject(), &manager).unwrap(),
        alice.reference(&kernel),
        index_key().commitment(),
        IntentNonce::from_bytes([0; 32]),
        &alice.device,
    )
    .unwrap();
    kernel
        .create_domain(&alice.caller(&kernel), &domain_genesis)
        .unwrap();

    // Rotate 1 (phase 1): empty seal.
    let dist_1 = kernel
        .prepare_key_distribution(
            &alice.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([1; 32]),
            &index_key(),
            &mut entropy,
        )
        .unwrap();
    let rot_1 = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(dist_1.distribution().clone()),
        },
        &HistorySealIndex::empty(DOMAIN),
        1,
    );
    let rot_1_id = apply_domain(&mut kernel, &rot_1);
    let binding_1 = kernel
        .historical_phase_secret_source(DOMAIN, rot_1_id)
        .unwrap()
        .clone();
    let secret_1 = phase_secret(&kernel, &alice);

    // Author `genesis_a` and a conflicting `genesis_b` in phase 1, but seal ONLY `genesis_a`
    // when advancing to phase 2!
    let genesis_a = file(&kernel, &alice, vec![], 10);
    let genesis_b = file(&kernel, &alice, vec![], 11);
    kernel.retain_history_candidate(&genesis_a).unwrap();
    kernel.retain_history_candidate(&genesis_b).unwrap();

    let seal_1 = seal_facts(&[&genesis_a]);
    let dist_2 = kernel
        .prepare_key_distribution(
            &alice.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([2; 32]),
            &index_key(),
            &mut entropy,
        )
        .unwrap();
    let rot_2 = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(dist_2.distribution().clone()),
        },
        &seal_1,
        2,
    );
    let rot_2_id = apply_sealed_domain(&mut kernel, &rot_2, &seal_1);
    let binding_2 = kernel
        .historical_phase_secret_source(DOMAIN, rot_2_id)
        .unwrap()
        .clone();
    let secret_2 = phase_secret(&kernel, &alice);

    // Author `child_a` in phase 2 descending from `genesis_a`.
    let child_a = file(&kernel, &alice, vec![genesis_a.id()], 12);
    kernel.retain_history_candidate(&child_a).unwrap();

    let mut content_facts = vec![genesis_a.original().clone(), child_a.original().clone()];
    content_facts.sort_by_key(|f| f.id());
    let mut phases_raw = vec![
        HistoricalPhaseMaterial {
            binding: &binding_1,
            secret: &secret_1,
        },
        HistoricalPhaseMaterial {
            binding: &binding_2,
            secret: &secret_2,
        },
    ];
    phases_raw.sort_by_key(|p| p.binding.distribution);

    let index_binding = kernel
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .clone();
    let key = index_key();
    let alice_binding = RecoveryMaterialBinding {
        user: alice.user,
        profile: IDENTITY_PROFILE,
        public_key: alice.root.recovery_public_key(),
    };
    let valid_controls = vec![
        ControlEvidence::UserGenesis(Box::new(alice.genesis.clone())),
        ControlEvidence::DomainGenesis(Box::new(domain_genesis.clone())),
        ControlEvidence::DomainControl(Box::new(rot_1.clone())),
        ControlEvidence::DomainControl(Box::new(rot_2.clone())),
    ];
    let valid_proofs = vec![(rot_2_id, seal_1.prove(RESOURCE))];

    let receipt = verify_historical_file_recovery(HistoricalFileRecoveryInput {
        binding: alice_binding,
        target: ResourceRef {
            domain: DOMAIN,
            resource: RESOURCE,
        },
        version: child_a.id(),
        settled_policy: rot_2_id,
        reader_policy: rot_2_id,
        index_binding: &index_binding,
        index: &key,
        phases: &phases_raw,
        controls: &valid_controls,
        seal_proofs: &valid_proofs,
        content_facts: &content_facts,
        seal_facts: &[],
    })
    .unwrap();
    assert_eq!(receipt.version(), child_a.id());

    // 1. Smuggling an unreferenced control (`carol.genesis`) into `controls` must be rejected.
    let mut extra_controls = valid_controls.clone();
    extra_controls.push(ControlEvidence::UserGenesis(Box::new(
        carol.genesis.clone(),
    )));
    assert!(matches!(
        verify_historical_file_recovery(HistoricalFileRecoveryInput {
            binding: alice_binding,
            target: ResourceRef {
                domain: DOMAIN,
                resource: RESOURCE,
            },
            version: child_a.id(),
            settled_policy: rot_2_id,
            reader_policy: rot_2_id,
            index_binding: &index_binding,
            index: &key,
            phases: &phases_raw,
            controls: &extra_controls,
            seal_proofs: &valid_proofs,
            content_facts: &content_facts,
            seal_facts: &[],
        }),
        Err(RuleError::InvalidChange)
    ));

    // 2. Rogue manager attempting to retroactively seal closed-phase `genesis_b` during phase 2
    // (`rot_rogue` on top of `rot_2` claiming `genesis_b`, which was signed under phase-1 `rot_1`)
    // must fail with `ClosedPhase` in cold verification!
    let rogue_seal = seal_facts(&[&genesis_b]);
    let rot_rogue = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &rogue_seal,
        99,
    );
    let rot_rogue_id = DomainControlId::from_object_id(rot_rogue.object_id());
    let mut rogue_controls = valid_controls.clone();
    rogue_controls.push(ControlEvidence::DomainControl(Box::new(rot_rogue)));
    let rogue_proofs = vec![
        (rot_2_id, seal_1.prove(RESOURCE)),
        (rot_rogue_id, rogue_seal.prove(RESOURCE)),
    ];
    let mut rogue_facts = vec![genesis_b.original().clone()];
    rogue_facts.sort_by_key(|f| f.id());
    let rogue_seal_facts = [genesis_a.original().clone()];
    let phase_1_only = [HistoricalPhaseMaterial {
        binding: &binding_1,
        secret: &secret_1,
    }];
    assert!(matches!(
        verify_historical_file_recovery(HistoricalFileRecoveryInput {
            binding: alice_binding,
            target: ResourceRef {
                domain: DOMAIN,
                resource: RESOURCE,
            },
            version: genesis_b.id(),
            settled_policy: rot_rogue_id,
            reader_policy: rot_rogue_id,
            index_binding: &index_binding,
            index: &key,
            phases: &phase_1_only,
            controls: &rogue_controls,
            seal_proofs: &rogue_proofs,
            content_facts: &rogue_facts,
            seal_facts: &rogue_seal_facts,
        }),
        Err(RuleError::ClosedPhase)
    ));

    // 3. Omitting `rot_2`'s non-empty seal proof so unsealed `genesis_b` hides `genesis_a`
    // must fail with `NonClosedSeal`!
    assert!(matches!(
        verify_historical_file_recovery(HistoricalFileRecoveryInput {
            binding: alice_binding,
            target: ResourceRef {
                domain: DOMAIN,
                resource: RESOURCE,
            },
            version: genesis_b.id(),
            settled_policy: rot_2_id,
            reader_policy: rot_2_id,
            index_binding: &index_binding,
            index: &key,
            phases: &phase_1_only,
            controls: &valid_controls,
            seal_proofs: &[],
            content_facts: &rogue_facts,
            seal_facts: &[],
        }),
        Err(RuleError::NonClosedSeal)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn anchored_domain_import_converges_across_retired_devices_while_unanchored_paths_stay_blocked() {
    let alice = Actor::new(10);
    let bob = Actor::new(20);
    let mut entropy = Entropy(0x70);

    // `live` observes the full lifecycle as it happens in real time.
    let mut live = Kernel::new(&mut entropy).unwrap();
    live.add_identity(alice.identity()).unwrap();
    live.add_identity(bob.identity()).unwrap();

    let mgr_0 = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let domain_genesis = DomainGenesis::sign(
        DOMAIN,
        alice.reference(&live),
        Appointment::new(0, alice.subject(), &mgr_0).unwrap(),
        alice.reference(&live),
        index_key().commitment(),
        IntentNonce::from_bytes([0x10; 32]),
        &alice.device,
    )
    .unwrap();
    live.create_domain(&alice.caller(&live), &domain_genesis)
        .unwrap();

    // Rotate 1 and admit Bob as Editor on `alice.device`.
    let dist_1 = live
        .prepare_key_distribution(
            &alice.caller(&live),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x11; 32]),
            &index_key(),
            &mut entropy,
        )
        .unwrap();
    let rot_1 = domain_record_with_seal(
        &live,
        &alice,
        &alice,
        &mgr_0,
        DomainChange::RotateSecret {
            distribution: Box::new(dist_1.distribution().clone()),
        },
        &HistorySealIndex::empty(DOMAIN),
        0x11,
    );
    let rot_1_id = apply_domain(&mut live, &rot_1);

    let root_fact = file(&live, &alice, vec![], 1);
    live.retain_history_candidate(&root_fact).unwrap();
    let seal_add_bob = seal_facts(&[&root_fact]);
    let add_bob = domain_record_with_seal(
        &live,
        &alice,
        &alice,
        &mgr_0,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        &seal_add_bob,
        0x12,
    );
    let add_bob_id = apply_sealed_domain(&mut live, &add_bob, &seal_add_bob);

    // Transfer ownership from `alice.device` to `bob.device`!
    let mgr_1 = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap();
    let transfer = domain_record_with_seal(
        &live,
        &alice,
        &alice,
        &mgr_0,
        DomainChange::TransferOwnership {
            to: bob.user,
            manager: Appointment::new(1, bob.subject(), &mgr_1).unwrap(),
            host: bob.reference(&live),
        },
        &HistorySealIndex::empty(DOMAIN),
        0x13,
    );
    let transfer_id = apply_domain(&mut live, &transfer);

    // Enroll `alice_next` and retire `alice.device`!
    let alice_next_dev = DeviceSigningKey::generate(&mut entropy).unwrap();
    let alice_next_recv = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let alice_next_subject = Subject {
        user: alice.user,
        device: alice_next_dev.device_id(),
    };
    let alice_next_mgr =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut entropy).unwrap();
    let alice_retire = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(alice.user),
                predecessor: alice.genesis.id(),
                term: 0,
                requester: alice.reference(&live),
                nonce: IntentNonce::from_bytes([0x14; 32]),
                action: DeviceChanges {
                    enroll: vec![
                        DeviceRegistration::sign(
                            alice.user,
                            EndpointId::from_bytes([0x14; 32]),
                            alice_next_recv.public_key(),
                            &alice_next_dev,
                        )
                        .unwrap(),
                    ],
                    retire: CanonicalSet::new(vec![alice.device.device_id()]),
                    next_manager: Some(
                        Appointment::new(1, alice_next_subject, &alice_next_mgr).unwrap(),
                    ),
                },
            },
            &alice.device,
        )
        .unwrap(),
        alice.reference(&live),
        &alice.manager,
    )
    .unwrap();
    live.apply_control(&ControlTransition::ObserveUser(Box::new(
        alice_retire.clone(),
    )))
    .unwrap();

    // Rotate keys under new owner `bob` so the domain is active and ready.
    let dist_2 = live
        .prepare_key_distribution(
            &bob.caller(&live),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x15; 32]),
            &index_key(),
            &mut entropy,
        )
        .unwrap();
    let rot_2 = domain_record_with_seal(
        &live,
        &bob,
        &bob,
        &mgr_1,
        DomainChange::RotateSecret {
            distribution: Box::new(dist_2.distribution().clone()),
        },
        &HistorySealIndex::empty(DOMAIN),
        0x15,
    );
    let rot_2_id = apply_domain(&mut live, &rot_2);

    // Extra descendant `seal_extra` outside an earlier anchor must NOT be accepted!
    let extra_record = domain_record_with_seal(
        &live,
        &bob,
        &bob,
        &mgr_1,
        DomainChange::RotateSecret {
            distribution: Box::new(
                live.prepare_key_distribution(
                    &bob.caller(&live),
                    DOMAIN,
                    PROFILE,
                    IntentNonce::from_bytes([0x16; 32]),
                    &index_key(),
                    &mut entropy,
                )
                .unwrap()
                .distribution()
                .clone(),
            ),
        },
        &HistorySealIndex::empty(DOMAIN),
        0x16,
    );

    // Now build a `joining` kernel (`alice_next` or a fresh peer) that receives user histories FIRST
    // (so `alice.device` is ALREADY retired before `DOMAIN` is ever seen!).
    let mut joining = Kernel::new(&mut entropy).unwrap();
    joining.add_identity(alice.identity()).unwrap();
    joining
        .apply_control(&ControlTransition::ObserveUser(Box::new(
            alice_retire.clone(),
        )))
        .unwrap();
    joining.add_identity(bob.identity()).unwrap();

    // 1. Unanchored `CreateDomain` MUST still fail with `DeviceRetired`!
    assert!(matches!(
        joining.apply_control(&ControlTransition::CreateDomain(Box::new(
            domain_genesis.clone()
        ))),
        Err(RuleError::DeviceRetired)
    ));

    let transitions_to_add_bob = vec![
        ControlTransition::CreateDomain(Box::new(domain_genesis.clone())),
        ControlTransition::ObserveDomain(Box::new(rot_1.clone())),
        ControlTransition::FinishDomain {
            domain: DOMAIN,
            control: rot_1_id,
            facts: vec![],
        },
        ControlTransition::ObserveDomain(Box::new(add_bob.clone())),
        ControlTransition::FinishDomain {
            domain: DOMAIN,
            control: add_bob_id,
            facts: vec![root_fact.original().clone()],
        },
    ];

    // 2. Attempting to smuggle `extra_record` beyond `anchored_heads = {rot_2_id}` must fail
    // with `NotAuthorized` and leave `joining` completely untouched (0 facts, no domain)!
    let mut with_smuggled = transitions_to_add_bob.clone();
    with_smuggled.extend([
        ControlTransition::ObserveDomain(Box::new(transfer.clone())),
        ControlTransition::FinishDomain {
            domain: DOMAIN,
            control: transfer_id,
            facts: vec![],
        },
        ControlTransition::ObserveDomain(Box::new(rot_2.clone())),
        ControlTransition::FinishDomain {
            domain: DOMAIN,
            control: rot_2_id,
            facts: vec![],
        },
        ControlTransition::ObserveDomain(Box::new(extra_record)),
    ]);
    assert!(matches!(
        joining.import_anchored_domain_controls(
            DOMAIN,
            domain_genesis.id(),
            &CanonicalSet::new(vec![rot_2_id]),
            &with_smuggled,
            std::slice::from_ref(&root_fact),
        ),
        Err(RuleError::NotAuthorized)
    ));
    assert!(joining.authority(DOMAIN).is_err());
    assert_eq!(joining.retained_fact_count(), 0);

    // 3. Importing up to `add_bob_id` (where management host is still retired `alice.device`)
    // succeeds AND immediately suspends management (`ManagementSuspended`) on `joining`!
    joining
        .import_anchored_domain_controls(
            DOMAIN,
            domain_genesis.id(),
            &CanonicalSet::new(vec![add_bob_id]),
            &transitions_to_add_bob,
            std::slice::from_ref(&root_fact),
        )
        .unwrap();
    assert!(matches!(
        joining.authority(DOMAIN).unwrap().manager(),
        Err(RuleError::ManagementHostUnavailable)
    ));
    assert_eq!(joining.retained_fact_count(), 1);

    // 4. Unanchored `observe_domain` for retired-requester `transfer` MUST still fail!
    assert!(matches!(
        joining.observe_domain(DOMAIN, &transfer),
        Err(RuleError::ManagementHostUnavailable | RuleError::DeviceRetired)
    ));

    // 5. Anchored import of the remaining prefix through `rot_2_id` (where management host is
    // active `bob.device`) succeeds, clears suspension, and converges to `live`'s exact checkpoint!
    let remaining = vec![
        ControlTransition::ObserveDomain(Box::new(transfer)),
        ControlTransition::FinishDomain {
            domain: DOMAIN,
            control: transfer_id,
            facts: vec![],
        },
        ControlTransition::ObserveDomain(Box::new(rot_2)),
        ControlTransition::FinishDomain {
            domain: DOMAIN,
            control: rot_2_id,
            facts: vec![],
        },
    ];
    joining
        .import_anchored_domain_controls(
            DOMAIN,
            domain_genesis.id(),
            &CanonicalSet::new(vec![rot_2_id]),
            &remaining,
            &[],
        )
        .unwrap();
    assert_eq!(
        joining.authority(DOMAIN).unwrap().heads(),
        live.authority(DOMAIN).unwrap().heads()
    );
    assert_eq!(
        joining
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap(),
        rot_2_id
    );
    assert_eq!(
        phase_secret(&joining, &bob).expose_secret(),
        phase_secret(&live, &bob).expose_secret()
    );

    // 6. Single-shot anchored import converges to the exact `ControlCheckpoint`!
    let mut full_chain = transitions_to_add_bob;
    full_chain.extend(remaining);
    let mut single_shot = Kernel::new(&mut entropy).unwrap();
    single_shot.add_identity(alice.identity()).unwrap();
    single_shot
        .apply_control(&ControlTransition::ObserveUser(Box::new(alice_retire)))
        .unwrap();
    single_shot.add_identity(bob.identity()).unwrap();
    single_shot
        .import_anchored_domain_controls(
            DOMAIN,
            domain_genesis.id(),
            &CanonicalSet::new(vec![rot_2_id]),
            &full_chain,
            std::slice::from_ref(&root_fact),
        )
        .unwrap();
    assert_eq!(single_shot.control_checkpoint(), live.control_checkpoint());
}
