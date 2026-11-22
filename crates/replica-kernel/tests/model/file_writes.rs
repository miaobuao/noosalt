use protocol_crypto::{CryptoError, DeviceSigningKey, ObjectKey};
use protocol_types::codec::WireValue;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::files::{
    DirectoryChange, FileVersion, FileVersionProposal, OpenedResourceFact, ResourceMetadata,
    SignedResourceFact,
};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

fn target() -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    }
}

fn proposal(parents: Vec<FactId>, root: u8) -> FileVersionProposal {
    let write_policy = parents
        .is_empty()
        .then_some(ResourceWritePolicy::DomainEditors);
    FileVersionProposal {
        target: target(),
        profile: PROFILE,
        parents: CanonicalSet::new(parents),
        version: FileVersion {
            content: content(ObjectId::from_bytes([root; 32]), 0),
            adopted_from: None,
            write_policy,
        },
    }
}

fn adoption(source: &OpenedResourceFact, parent: FactId) -> FileVersionProposal {
    let mut result = proposal(vec![parent], 0);
    result.version = file_version(source).clone();
    result.version.adopted_from = Some(source.id());
    result.version.write_policy = None;
    result
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn file_metadata_proposals_use_one_signed_admission_path() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let secret = phase_secret(&kernel, &alice);
    let mut entropy = Entropy(0x90);
    let caller = alice.caller(&kernel);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let create = proposal(vec![], 1);
    let plan = kernel.plan_file_version(&caller, &create).unwrap();
    assert!(plan.fact().is_genesis());
    assert!(kernel.file_history(&reader).unwrap().versions().is_empty());
    let prepared = kernel
        .prepare_file_plan_admission(&caller, &plan, &secret, &alice.device, &mut entropy)
        .unwrap();
    let first = prepared.fact().clone();
    assert_eq!(
        SignedResourceFact::from_canonical_bytes(&first.original().to_canonical_bytes()),
        Ok(first.original().clone())
    );
    assert_eq!(kernel.commit_admission(prepared), Ok(first.id()));
    assert!(matches!(
        kernel.plan_file_version(&caller, &create),
        Err(RuleError::ResourceAlreadyExists)
    ));

    let save = proposal(vec![first.id()], 2);
    let plan = kernel.plan_file_version(&caller, &save).unwrap();
    assert_eq!(plan.fact().parents.as_slice(), [first.id()]);
    assert_eq!(plan.fact().profile, PROFILE);
    let prepared = kernel
        .prepare_file_plan_admission(&caller, &plan, &secret, &alice.device, &mut entropy)
        .unwrap();
    let second = prepared.fact().id();
    kernel.commit_admission(prepared).unwrap();

    // An ordinary save never pretends to have edited a newer, unseen version.
    let old_base_plan = kernel.plan_file_version(&caller, &save).unwrap();
    assert_eq!(old_base_plan.fact().parents.as_slice(), [first.id()]);
    let before_preview = kernel.file_history(&reader).unwrap();
    assert_eq!(kernel.read_fact(&reader, first.id()).unwrap(), &first);
    assert_eq!(kernel.file_history(&reader).unwrap(), before_preview);

    let plan = kernel
        .plan_file_version(&caller, &adoption(&first, second))
        .unwrap();
    assert_eq!(plan.fact().parents.as_slice(), [second]);
    let ResourceMetadata::File(restored) = &plan.fact().metadata else {
        panic!("expected a file")
    };
    assert_eq!(restored.content.root_id(), ObjectId::from_bytes([1; 32]));
    assert_eq!(restored.content.length(), 0);
    assert_eq!(restored.adopted_from, Some(first.id()));
    let prepared = kernel
        .prepare_file_plan_admission(&caller, &plan, &secret, &alice.device, &mut entropy)
        .unwrap();
    let restored = prepared.fact().id();
    assert_ne!(restored, first.id());
    kernel.commit_admission(prepared).unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [first.id(), second, restored]
    );

    let mut forged = first.original().clone();
    forged.encrypted.ciphertext[0] ^= 1;
    let decoded = SignedResourceFact::from_canonical_bytes(&forged.to_canonical_bytes()).unwrap();
    assert!(matches!(
        open_fact(&kernel, &alice, decoded),
        Err(RuleError::Crypto(CryptoError::InvalidSignature))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn proposals_reject_invalid_binding_audit_content_and_excluded_sources() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let caller = alice.caller(&kernel);
    let first = file(&kernel, &alice, vec![], 1);
    let unsealed = file(&kernel, &alice, vec![first.id()], 2);
    kernel.retain_history_candidate(&first).unwrap();
    kernel.retain_history_candidate(&unsealed).unwrap();
    let other = resource_fact(
        &kernel,
        &alice,
        ResourceId::from_bytes([3; 32]),
        vec![],
        first.body().metadata.clone(),
    );
    kernel.retain_history_candidate(&other).unwrap();
    assert!(matches!(
        kernel.plan_file_version(&caller, &adoption(&other, first.id())),
        Err(RuleError::WrongScope)
    ));
    let missing = FactId::from_object_id(ObjectId::from_bytes([4; 32]));
    let mut missing_source = adoption(&first, first.id());
    missing_source.version.adopted_from = Some(missing);
    assert!(
        matches!(kernel.plan_file_version(&caller, &missing_source), Err(RuleError::MissingFact(id)) if id == missing)
    );
    let mut wrong_content = adoption(&first, first.id());
    wrong_content.version.content = content(wrong_content.version.content.root_id(), 0);
    assert!(matches!(
        kernel.plan_file_version(&caller, &wrong_content),
        Err(RuleError::InvalidResourceMetadata)
    ));
    for field in 0..4 {
        let mut wrong_context = adoption(&first, first.id());
        let original = wrong_context.version.content.root();
        let mut binding = original.binding();
        if field == 0 {
            binding.domain_id = AccessDomainId::from_bytes([0x91; 32]);
        } else if field == 1 {
            binding.plaintext_length += 1;
        }
        wrong_context.version.content = replica_kernel::files::FileContentRef::new(
            replica_kernel::objects::ManifestDescriptor::new(
                binding,
                ObjectKey::from_bytes(if field == 2 {
                    [0x56; 32]
                } else {
                    *original.key().expose_secret()
                }),
                u64::from(field == 3),
                original.content_length(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            kernel.plan_file_version(&caller, &wrong_context),
            Err(RuleError::InvalidResourceMetadata)
        ));
        if field == 0 {
            let mut foreign = first.body().clone();
            foreign.metadata = ResourceMetadata::File(wrong_context.version);
            let foreign = seal_fact(&kernel, &alice, foreign, &alice.device);
            assert!(matches!(
                kernel.retain_history_candidate(&foreign),
                Err(RuleError::InvalidResourceMetadata)
            ));
            assert!(matches!(
                kernel.prepare_admission(&caller, &foreign),
                Err(RuleError::InvalidResourceMetadata)
            ));
        }
    }
    let mut wrong_profile = proposal(vec![first.id()], 1);
    wrong_profile.profile = ProtocolProfileId::from_bytes([4; 32]);
    assert!(matches!(
        kernel.plan_file_version(&caller, &wrong_profile),
        Err(RuleError::InvalidResourceMetadata)
    ));
    let directory = resource_fact(
        &kernel,
        &alice,
        ResourceId::from_bytes([5; 32]),
        vec![],
        ResourceMetadata::Directory(DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        }),
    );
    kernel.retain_history_candidate(&directory).unwrap();
    let mut wrong_kind = proposal(vec![directory.id()], 1);
    wrong_kind.target.resource = directory.body().resource;
    assert!(matches!(
        kernel.plan_file_version(&caller, &wrong_kind),
        Err(RuleError::WrongResourceKind)
    ));

    let competing = file(&kernel, &alice, vec![], 3);
    kernel.retain_history_candidate(&competing).unwrap();
    assert!(matches!(
        kernel.plan_file_version(&caller, &adoption(&first, first.id())),
        Err(RuleError::AmbiguousResource)
    ));

    let grant_seal = seal_index(&kernel, DOMAIN, vec![first.id()].clone());
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![first.id()],
        1,
    );
    apply_sealed_domain(&mut kernel, &grant, &grant_seal);
    assert!(matches!(
        kernel.plan_file_version(&caller, &adoption(&unsealed, first.id())),
        Err(RuleError::ClosedPhase)
    ));
    assert!(
        kernel
            .plan_file_version(&caller, &adoption(&first, first.id()))
            .is_ok()
    );
    assert!(matches!(
        kernel.plan_file_version(&bob.caller(&kernel), &adoption(&first, first.id())),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn file_plans_and_admissions_recheck_control_identity_lock_and_kernel_instance() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for invalidation in 0..3 {
        let (mut kernel, manager) = setup(&[&alice, &bob]);
        let secret = phase_secret(&kernel, &alice);
        let mut entropy = Entropy(0x90);
        let caller = alice.caller(&kernel);
        let first = file(&kernel, &alice, vec![], 1);
        kernel.retain_history_candidate(&first).unwrap();
        let plan = kernel
            .plan_file_version(&caller, &adoption(&first, first.id()))
            .unwrap();
        let prepared = kernel
            .prepare_file_plan_admission(&caller, &plan, &secret, &alice.device, &mut entropy)
            .unwrap();
        assert!(matches!(
            kernel.prepare_file_plan_admission(
                &bob.caller(&kernel),
                &plan,
                &secret,
                &bob.device,
                &mut entropy
            ),
            Err(RuleError::WrongSubject)
        ));
        let other = Kernel::new(&mut Entropy(0xf1)).unwrap();
        assert!(matches!(
            other.prepare_file_plan_admission(&caller, &plan, &secret, &alice.device, &mut entropy),
            Err(RuleError::StaleGeneration)
        ));
        match invalidation {
            0 => {
                let change_seal = seal_index(&kernel, DOMAIN, vec![first.id()].clone());
                let change = domain_record(
                    &kernel,
                    &alice,
                    &alice,
                    &manager,
                    DomainChange::Seal,
                    vec![first.id()],
                    1,
                );
                apply_sealed_domain(&mut kernel, &change, &change_seal);
            }
            1 => {
                let device = DeviceSigningKey::generate(&mut Entropy(70)).unwrap();
                let change = user_record(
                    &alice,
                    alice.genesis.id(),
                    DeviceChanges {
                        enroll: vec![registration(alice.user, &device, 71)],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                    1,
                );
                kernel.observe_user(&change).unwrap();
            }
            _ => {
                kernel.lock().unwrap();
                assert!(matches!(
                    kernel.prepare_file_plan_admission(
                        &caller,
                        &plan,
                        &secret,
                        &alice.device,
                        &mut entropy
                    ),
                    Err(RuleError::Locked)
                ));
                kernel.unlock(alice.subject(), &alice.device).unwrap();
            }
        }
        let fresh = alice.caller(&kernel);
        assert!(matches!(
            kernel.prepare_file_plan_admission(&fresh, &plan, &secret, &alice.device, &mut entropy),
            Err(RuleError::StaleGeneration)
        ));
        assert_eq!(
            kernel.commit_admission(prepared),
            Err(RuleError::StaleGeneration)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fixed_file_reauthorization_rechecks_sources_binding_and_idempotent_genesis() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let secret = phase_secret(&kernel, &alice);
    let mut entropy = Entropy(0x90);
    let caller = alice.caller(&kernel);
    let first = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&first).unwrap();
    let plan = kernel
        .plan_file_version(&caller, &adoption(&first, first.id()))
        .unwrap();
    let fixed = plan.fact().clone();
    let prepared = kernel
        .prepare_fixed_file_admission(&caller, &fixed, &secret, &alice.device, &mut entropy)
        .unwrap();
    assert_eq!(prepared.fact().body(), &fixed);
    for field in 0..4 {
        let mut changed = fixed.clone();
        match field {
            0 => changed.resource = ResourceId::from_bytes([0x90; 32]),
            1 => changed.profile = ProtocolProfileId::from_bytes([0x91; 32]),
            2 => {
                let ResourceMetadata::File(version) = &mut changed.metadata else {
                    unreachable!()
                };
                version.content =
                    content(ObjectId::from_bytes([0x92; 32]), version.content.length());
            }
            _ => {
                let ResourceMetadata::File(version) = &mut changed.metadata else {
                    unreachable!()
                };
                version.adopted_from =
                    Some(FactId::from_object_id(ObjectId::from_bytes([0x93; 32])));
            }
        }
        assert!(
            kernel
                .prepare_fixed_file_admission(
                    &caller,
                    &changed,
                    &secret,
                    &alice.device,
                    &mut entropy
                )
                .is_err()
        );
    }
    let retried = kernel
        .prepare_signed_file_admission(&caller, &first)
        .unwrap();
    assert_eq!(retried.fact(), &first);
    let mut competing = first.body().clone();
    let ResourceMetadata::File(version) = &mut competing.metadata else {
        unreachable!()
    };
    version.content = content(ObjectId::from_bytes([0x94; 32]), version.content.length());
    assert!(matches!(
        kernel.prepare_fixed_file_admission(
            &caller,
            &competing,
            &secret,
            &alice.device,
            &mut entropy
        ),
        Err(RuleError::ResourceAlreadyExists)
    ));
    kernel.commit_admission(prepared).unwrap();
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(kernel.file_history(&reader).unwrap().versions().len(), 2);
}
