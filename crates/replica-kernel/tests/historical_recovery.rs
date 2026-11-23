use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, HpkeReceivingKey, ManagementSigningKey,
    RecoveryMaterialBinding,
};
use protocol_types::control::ControlScope;
use protocol_types::seal::HistorySealIndex;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::*;

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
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

#[derive(Default)]
struct MemoryObjects {
    objects: std::collections::BTreeMap<ObjectId, protocol_types::cipher::CipherObjectV1>,
}

impl replica_kernel::repository::ObjectRepository for MemoryObjects {
    fn store_id(&self) -> LocalStoreId {
        LocalStoreId::from_bytes([0x44; 32])
    }

    fn recover(&mut self) -> Result<(), replica_kernel::repository::RepositoryError> {
        Ok(())
    }

    fn read(
        &self,
        id: ObjectId,
    ) -> Result<
        Option<protocol_types::cipher::CipherObjectV1>,
        replica_kernel::repository::RepositoryError,
    > {
        Ok(self.objects.get(&id).cloned())
    }

    fn publish(
        &mut self,
        object: &protocol_types::cipher::CipherObjectV1,
    ) -> Result<ObjectId, replica_kernel::repository::RepositoryError> {
        let id = object.id();
        self.objects.insert(id, object.clone());
        Ok(id)
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), replica_kernel::repository::RepositoryError> {
        self.objects.remove(&id);
        Ok(())
    }
}

struct CountEntropy {
    seed: u8,
    draws: usize,
}

impl protocol_crypto::EntropySource for CountEntropy {
    fn fill_256_bits(
        &mut self,
        output: &mut [u8; 32],
    ) -> Result<(), protocol_crypto::EntropyUnavailable> {
        self.draws += 1;
        output.fill(self.seed);
        self.seed = self.seed.wrapping_add(1);
        Ok(())
    }
}

fn build_validated_body(
    index: &DomainIndexKey,
    parts: &[&[u8]],
    store: &mut MemoryObjects,
    entropy: &mut impl protocol_crypto::EntropySource,
) -> (
    replica_kernel::files::FileContentRef,
    replica_kernel::objects::ValidatedFileBodyClosure,
    Vec<ObjectId>,
) {
    use replica_kernel::objects::{
        FileBodyClosureValidation, ManifestNode, ManifestPosition, seal_chunk, seal_manifest,
    };
    use replica_kernel::repository::ObjectRepository;

    let mut chunks = Vec::new();
    let mut descriptors = Vec::new();
    for part in parts {
        let chunk = seal_chunk(index, part, entropy).unwrap();
        chunks.push(store.publish(&chunk.object).unwrap());
        descriptors.push(chunk.descriptor);
    }
    let node = if parts.is_empty() {
        ManifestNode::EmptyRoot
    } else {
        ManifestNode::Leaf(descriptors)
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, entropy).unwrap();
    store.publish(&root.object).unwrap();
    let content = replica_kernel::files::FileContentRef::new(root.descriptor).unwrap();

    let mut validation =
        FileBodyClosureValidation::new(content.clone().into_root(), index).unwrap();
    while let Some(binding) = validation.next_object() {
        validation
            .supply(&store.read(binding.object_id).unwrap().unwrap())
            .unwrap();
    }
    (content, validation.finish().unwrap(), chunks)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_bundle_cold_opens_checks_body_inventory_restores_ranges_and_rejects_tampering() {
    use protocol_crypto::{CryptoError, open_recovery_bundle, seal_recovery_bundle};
    use protocol_types::codec::{DecodeError, Encoder, SchemaVersion, WireValue};
    use protocol_types::recovery::{EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1};
    use replica_kernel::files::{FileVersion, ResourceMetadata};
    use replica_kernel::objects::ObjectError;

    let alice = Actor::new(10);
    let carol = Actor::new(40);
    let mut entropy = Entropy(0x80);
    let key = index_key();
    let mut store = MemoryObjects::default();

    let (empty_content, empty_body, _) = build_validated_body(&key, &[], &mut store, &mut entropy);
    let (multi_content, multi_body, multi_chunks) = build_validated_body(
        &key,
        &[b"alpha-", b"\x00\xff", b"-omega"],
        &mut store,
        &mut entropy,
    );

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
        key.commitment(),
        IntentNonce::from_bytes([0x20; 32]),
        &alice.device,
    )
    .unwrap();
    kernel
        .create_domain(&alice.caller(&kernel), &domain_genesis)
        .unwrap();

    let dist_1 = kernel
        .prepare_key_distribution(
            &alice.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x21; 32]),
            &key,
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
        0x21,
    );
    let rot_1_id = apply_domain(&mut kernel, &rot_1);
    let binding_1 = kernel
        .historical_phase_secret_source(DOMAIN, rot_1_id)
        .unwrap()
        .clone();
    let secret_1 = phase_secret(&kernel, &alice);

    let fact_empty = resource_fact(
        &kernel,
        &alice,
        RESOURCE,
        vec![],
        ResourceMetadata::File(FileVersion {
            content: empty_content,
            adopted_from: None,
            write_policy: Some(ResourceWritePolicy::DomainEditors),
        }),
    );
    kernel.retain_history_candidate(&fact_empty).unwrap();

    let seal_1 = seal_facts(&[&fact_empty]);
    let dist_2 = kernel
        .prepare_key_distribution(
            &alice.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x22; 32]),
            &key,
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
        0x22,
    );
    let rot_2_id = apply_sealed_domain(&mut kernel, &rot_2, &seal_1);
    let binding_2 = kernel
        .historical_phase_secret_source(DOMAIN, rot_2_id)
        .unwrap()
        .clone();
    let secret_2 = phase_secret(&kernel, &alice);

    let fact_multi = resource_fact(
        &kernel,
        &alice,
        RESOURCE,
        vec![fact_empty.id()],
        ResourceMetadata::File(FileVersion {
            content: multi_content,
            adopted_from: None,
            write_policy: None,
        }),
    );
    kernel.retain_history_candidate(&fact_multi).unwrap();

    let index_binding = kernel
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .clone();
    let controls = vec![
        ControlEvidence::UserGenesis(Box::new(alice.genesis.clone())),
        ControlEvidence::DomainGenesis(Box::new(domain_genesis)),
        ControlEvidence::DomainControl(Box::new(rot_1)),
        ControlEvidence::DomainControl(Box::new(rot_2)),
    ];
    let proofs = vec![(rot_2_id, seal_1.prove(RESOURCE))];
    let mut content_facts = vec![fact_empty.original().clone(), fact_multi.original().clone()];
    content_facts.sort_by_key(|f| f.id());
    let mut phases = vec![
        HistoricalPhaseMaterial {
            binding: &binding_1,
            secret: &secret_1,
        },
        HistoricalPhaseMaterial {
            binding: &binding_2,
            secret: &secret_2,
        },
    ];
    phases.sort_by_key(|p| p.binding.distribution);
    drop(kernel);

    let alice_binding = RecoveryMaterialBinding {
        user: alice.user,
        profile: IDENTITY_PROFILE,
        public_key: alice.root.recovery_public_key(),
    };
    let carol_binding = RecoveryMaterialBinding {
        user: carol.user,
        profile: IDENTITY_PROFILE,
        public_key: carol.root.recovery_public_key(),
    };
    let backup = BackupId::from_bytes([0x91; 32]);
    let target = ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    };

    // 1. Mismatched body root and unauthorized reader must be rejected BEFORE drawing entropy.
    let mut guarded_entropy = CountEntropy { seed: 1, draws: 0 };
    assert!(matches!(
        seal_file_recovery_bundle(
            backup,
            &empty_body,
            HistoricalFileRecoveryInput {
                binding: alice_binding,
                target,
                version: fact_multi.id(),
                settled_policy: rot_2_id,
                reader_policy: rot_2_id,
                index_binding: &index_binding,
                index: &key,
                phases: &phases,
                controls: &controls,
                seal_proofs: &proofs,
                content_facts: &content_facts,
                seal_facts: &[],
            },
            &mut guarded_entropy,
        ),
        Err(RecoveryBundleError::BodyInventoryMismatch)
    ));
    assert_eq!(guarded_entropy.draws, 0);

    let mut carol_controls = controls.clone();
    carol_controls.insert(
        0,
        ControlEvidence::UserGenesis(Box::new(carol.genesis.clone())),
    );
    assert!(matches!(
        seal_file_recovery_bundle(
            backup,
            &multi_body,
            HistoricalFileRecoveryInput {
                binding: carol_binding,
                target,
                version: fact_multi.id(),
                settled_policy: rot_2_id,
                reader_policy: rot_2_id,
                index_binding: &index_binding,
                index: &key,
                phases: &phases,
                controls: &carol_controls,
                seal_proofs: &proofs,
                content_facts: &content_facts,
                seal_facts: &[],
            },
            &mut guarded_entropy,
        ),
        Err(RecoveryBundleError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!(guarded_entropy.draws, 0);

    // 2. Seal multi-chunk and empty-root bundles and round-trip canonical wire bytes.
    let sealed_multi = seal_file_recovery_bundle(
        backup,
        &multi_body,
        HistoricalFileRecoveryInput {
            binding: alice_binding,
            target,
            version: fact_multi.id(),
            settled_policy: rot_2_id,
            reader_policy: rot_2_id,
            index_binding: &index_binding,
            index: &key,
            phases: &phases,
            controls: &controls,
            seal_proofs: &proofs,
            content_facts: &content_facts,
            seal_facts: &[],
        },
        &mut guarded_entropy,
    )
    .unwrap();
    assert_eq!(guarded_entropy.draws, 3);
    let wire_multi = sealed_multi.to_canonical_bytes();
    let sealed_multi = EncryptedRecoveryBundleV1::from_canonical_bytes(&wire_multi).unwrap();

    let empty_backup = BackupId::from_bytes([0x92; 32]);
    let empty_facts = [fact_empty.original().clone()];
    let empty_phases = [HistoricalPhaseMaterial {
        binding: &binding_1,
        secret: &secret_1,
    }];
    let sealed_empty = seal_file_recovery_bundle(
        empty_backup,
        &empty_body,
        HistoricalFileRecoveryInput {
            binding: alice_binding,
            target,
            version: fact_empty.id(),
            settled_policy: rot_1_id,
            reader_policy: rot_1_id,
            index_binding: &index_binding,
            index: &key,
            phases: &empty_phases,
            controls: &controls[..3],
            seal_proofs: &[],
            content_facts: &empty_facts,
            seal_facts: &[],
        },
        &mut entropy,
    )
    .unwrap();

    // 3. Reject wrong key, wrong backup/profile/identity context, and outer HPKE mutations.
    let alice_recv = alice.root.recovery_receiving_key();
    let carol_recv = carol.root.recovery_receiving_key();
    let expected = RecoveryEnvelopeContextV1 {
        user: alice.user,
        backup,
        profile: PROFILE,
    };
    assert!(matches!(
        open_file_recovery_bundle(alice_binding, &expected, &carol_recv, &sealed_multi),
        Err(RecoveryBundleError::Crypto(CryptoError::EnvelopeMismatch))
    ));
    assert!(matches!(
        open_file_recovery_bundle(
            carol_binding,
            &RecoveryEnvelopeContextV1 {
                user: carol.user,
                backup,
                profile: PROFILE,
            },
            &carol_recv,
            &sealed_multi,
        ),
        Err(RecoveryBundleError::Crypto(_))
    ));
    assert!(matches!(
        open_file_recovery_bundle(
            alice_binding,
            &RecoveryEnvelopeContextV1 {
                user: alice.user,
                backup: empty_backup,
                profile: PROFILE,
            },
            &alice_recv,
            &sealed_multi,
        ),
        Err(RecoveryBundleError::Crypto(CryptoError::EnvelopeMismatch))
    ));
    assert!(matches!(
        open_file_recovery_bundle(
            alice_binding,
            &RecoveryEnvelopeContextV1 {
                user: alice.user,
                backup,
                profile: ProtocolProfileId::from_bytes([0xc9; 32]),
            },
            &alice_recv,
            &sealed_multi,
        ),
        Err(RecoveryBundleError::Crypto(CryptoError::EnvelopeMismatch))
    ));
    assert!(matches!(
        open_file_recovery_bundle(
            RecoveryMaterialBinding {
                profile: IdentityProfileId::from_bytes([0xd9; 32]),
                ..alice_binding
            },
            &expected,
            &alice_recv,
            &sealed_multi,
        ),
        Err(RecoveryBundleError::Rule(RuleError::WrongScope))
    ));

    let mut bad_env = sealed_multi.clone();
    bad_env.envelope.ciphertext[0] ^= 1;
    assert!(matches!(
        open_file_recovery_bundle(alice_binding, &expected, &alice_recv, &bad_env),
        Err(RecoveryBundleError::Crypto(_))
    ));
    let mut bad_nonce = sealed_multi.clone();
    let mut nonce_bytes = *bad_nonce.nonce.as_bytes();
    nonce_bytes[0] ^= 1;
    bad_nonce.nonce = protocol_types::cipher::ObjectNonce::from_bytes(nonce_bytes);
    assert!(matches!(
        open_file_recovery_bundle(alice_binding, &expected, &alice_recv, &bad_nonce),
        Err(RecoveryBundleError::Crypto(_))
    ));
    let mut bad_cipher = sealed_multi.clone();
    bad_cipher.ciphertext[0] ^= 1;
    assert!(matches!(
        open_file_recovery_bundle(alice_binding, &expected, &alice_recv, &bad_cipher),
        Err(RecoveryBundleError::Crypto(_))
    ));

    // 4. Defeat sender-forged inner payloads wrapped to Alice's public `RecoveryPublicKey`:
    //    (a) Extra smuggled `ObjectId` in `body_objects` -> rejected at `finish()` as `BodyInventoryMismatch`.
    //    (b) Omitted chunk `ObjectId` in `body_objects` -> rejected before chunk supply as `UnexpectedBodyObject`.
    //    (c) Corrupted `DomainIndexKey` bytes against commitment -> rejected during decode as `InvalidValue`.
    let encode_forged = |body_ids: &CanonicalSet<ObjectId>, bad_index: bool| {
        let mut enc = Encoder::default();
        enc.array(16);
        SchemaVersion.encode(&mut enc);
        enc.bytes(b"resource-file-recovery-bundle-payload-v1");
        backup.encode(&mut enc);
        PROFILE.encode(&mut enc);
        target.encode(&mut enc);
        fact_multi.id().encode(&mut enc);
        rot_2_id.encode(&mut enc);
        rot_2_id.encode(&mut enc);
        body_ids.encode(&mut enc);
        index_binding.encode(&mut enc);
        if bad_index {
            enc.bytes(&[0xff; 32]);
        } else {
            enc.bytes(key.expose_secret());
        }
        enc.array(phases.len() as u64);
        for p in &phases {
            enc.array(2);
            p.binding.encode(&mut enc);
            enc.bytes(p.secret.expose_secret());
        }
        enc.array(controls.len() as u64);
        for c in &controls {
            c.encode(&mut enc);
        }
        enc.array(proofs.len() as u64);
        for (cid, prf) in &proofs {
            enc.array(2);
            cid.encode(&mut enc);
            prf.encode(&mut enc);
        }
        enc.array(content_facts.len() as u64);
        for f in &content_facts {
            f.encode(&mut enc);
        }
        enc.array(0);
        seal_recovery_bundle(
            &expected,
            alice.root.recovery_public_key(),
            &enc.into_bytes(),
            &mut Entropy(0xee),
        )
        .unwrap()
    };

    let forged_bad_index = encode_forged(multi_body.objects(), true);
    assert!(matches!(
        open_file_recovery_bundle(alice_binding, &expected, &alice_recv, &forged_bad_index),
        Err(RecoveryBundleError::Decode(DecodeError::InvalidValue))
    ));

    let mut inflated_ids = multi_body.objects().as_slice().to_vec();
    inflated_ids.push(ObjectId::from_bytes([0xfe; 32]));
    let forged_extra_obj = encode_forged(&CanonicalSet::new(inflated_ids), false);
    let opened_extra =
        open_file_recovery_bundle(alice_binding, &expected, &alice_recv, &forged_extra_obj)
            .unwrap();
    let mut check_extra = opened_extra.open_body_check().unwrap();
    while check_extra.step(&store).unwrap().is_some() {}
    assert!(matches!(
        check_extra.finish(),
        Err(RecoveryBundleError::BodyInventoryMismatch)
    ));

    let omitted_chunk = multi_chunks[1];
    let shrunk_ids: Vec<ObjectId> = multi_body
        .objects()
        .as_slice()
        .iter()
        .copied()
        .filter(|&id| id != omitted_chunk)
        .collect();
    let forged_omitted = encode_forged(&CanonicalSet::new(shrunk_ids), false);
    let opened_omitted =
        open_file_recovery_bundle(alice_binding, &expected, &alice_recv, &forged_omitted).unwrap();
    let mut check_omitted = opened_omitted.open_body_check().unwrap();
    let mut omitted_err = None;
    loop {
        match check_omitted.step(&store) {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                omitted_err = Some(err);
                break;
            }
        }
    }
    assert_eq!(
        omitted_err,
        Some(RecoveryBundleError::UnexpectedBodyObject(omitted_chunk))
    );
    let mut range_omitted = opened_omitted.open_range_reader(6..8).unwrap();
    assert!(range_omitted.step(&store).is_ok()); // Root manifest is in `shrunk_ids`.
    assert!(matches!(
        range_omitted.step(&store),
        Err(RecoveryBundleError::UnexpectedBodyObject(id)) if id == omitted_chunk
    ));

    // 5. Cold-open genuine bundles, validate body closures (including missing/corrupt detection),
    //    and stream full + cross-chunk byte ranges without any live `Kernel`!
    let opened_multi =
        open_file_recovery_bundle(alice_binding, &expected, &alice_recv, &sealed_multi).unwrap();
    assert!(!format!("{opened_multi:?}").contains(&format!("{:?}", key.expose_secret())));
    assert_eq!(opened_multi.version(), fact_multi.id());
    assert_eq!(opened_multi.body_objects(), multi_body.objects());

    let mut missing_store = MemoryObjects {
        objects: store.objects.clone(),
    };
    missing_store.objects.remove(&multi_chunks[2]);
    let mut check_missing = opened_multi.open_body_check().unwrap();
    let mut missing_err = None;
    loop {
        match check_missing.step(&missing_store) {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                missing_err = Some(err);
                break;
            }
        }
    }
    assert_eq!(
        missing_err,
        Some(RecoveryBundleError::MissingBodyObject(multi_chunks[2]))
    );

    let mut check_ok = opened_multi.open_body_check().unwrap();
    while check_ok.step(&store).unwrap().is_some() {}
    let verified_body = check_ok.finish().unwrap();
    assert_eq!(verified_body.version(), fact_multi.id());
    assert_eq!(verified_body.body().objects(), multi_body.objects());

    let mut full_reader = opened_multi.open_full_reader().unwrap();
    let mut full_bytes = Vec::new();
    loop {
        match full_reader.step(&store).unwrap() {
            RecoveryBundleReadStep::Manifest => {}
            RecoveryBundleReadStep::Fragment(frag) => {
                assert_eq!(frag.offset(), full_bytes.len() as u64);
                full_bytes.extend_from_slice(frag.as_bytes());
            }
            RecoveryBundleReadStep::Complete => break,
        }
    }
    full_reader.finish().unwrap();
    assert_eq!(full_bytes, b"alpha-\x00\xff-omega");

    let mut slice_reader = opened_multi.open_range_reader(4..10).unwrap();
    let mut slice_bytes = Vec::new();
    loop {
        match slice_reader.step(&store).unwrap() {
            RecoveryBundleReadStep::Manifest => {}
            RecoveryBundleReadStep::Fragment(frag) => {
                assert_eq!(frag.offset(), 4 + slice_bytes.len() as u64);
                slice_bytes.extend_from_slice(frag.as_bytes());
            }
            RecoveryBundleReadStep::Complete => break,
        }
    }
    slice_reader.finish().unwrap();
    assert_eq!(slice_bytes, b"a-\x00\xff-o");
    assert!(matches!(
        opened_multi.open_range_reader(0..15),
        Err(RecoveryBundleError::Object(ObjectError::InvalidRange))
    ));

    // Empty-root bundle cold-validates and reads 0 bytes cleanly.
    let opened_empty = open_file_recovery_bundle(
        alice_binding,
        &RecoveryEnvelopeContextV1 {
            user: alice.user,
            backup: empty_backup,
            profile: PROFILE,
        },
        &alice_recv,
        &sealed_empty,
    )
    .unwrap();
    let mut empty_check = opened_empty.open_body_check().unwrap();
    while empty_check.step(&store).unwrap().is_some() {}
    assert_eq!(
        empty_check.finish().unwrap().body().objects(),
        empty_body.objects()
    );
    let mut empty_reader = opened_empty.open_full_reader().unwrap();
    assert!(matches!(
        empty_reader.step(&store).unwrap(),
        RecoveryBundleReadStep::Complete
    ));
    empty_reader.finish().unwrap();

    // Verify open_recovery_bundle round-trip wasn't shadowed.
    let _ = open_recovery_bundle(
        &expected,
        alice_binding.public_key,
        &alice_recv,
        &sealed_multi,
    )
    .unwrap();
}
