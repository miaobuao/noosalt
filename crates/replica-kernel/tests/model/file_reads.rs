use protocol_crypto::ManagementSigningKey;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, Role};
use replica_kernel::files::{DirectoryChange, ResourceMetadata};
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

fn target() -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn selected_versions_survive_duplicates_successors_and_unrelated_genesis_not_binding_conflicts() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(&kernel);
    let first = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&first).unwrap();
    let reader = kernel
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[],
            },
        )
        .unwrap();
    assert_eq!(reader.target(), target());
    assert_eq!(reader.version(), first.id());

    kernel.retain_history_candidate(&first).unwrap();
    let second = file(&kernel, &alice, vec![first.id()], 2);
    kernel.retain_history_candidate(&second).unwrap();
    let unrelated = resource_fact(
        &kernel,
        &alice,
        ResourceId::from_bytes([3; 32]),
        vec![],
        first.body().metadata.clone(),
    );
    kernel.retain_history_candidate(&unrelated).unwrap();

    let domain = AccessDomainId::from_bytes([4; 32]);
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(domain), &mut Entropy(0x70)).unwrap();
    let genesis = DomainGenesis::sign(
        domain,
        alice.reference(&kernel),
        Appointment::new(0, alice.subject(), &manager).unwrap(),
        alice.reference(&kernel),
        protocol_crypto::DomainIndexKey::from_bytes(domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([5; 32]),
        &alice.device,
    )
    .unwrap();
    kernel.create_domain(&caller, &genesis).unwrap();
    make_ready_in(&mut kernel, &alice, &manager, domain, vec![]);
    let mut other = first.body().clone();
    other.domain = domain;
    other.policy = kernel.authority(domain).unwrap().current_control().unwrap();
    let ResourceMetadata::File(version) = &mut other.metadata else {
        unreachable!()
    };
    version.content = content_in(domain, ObjectId::from_bytes([6; 32]), 0);
    let other = seal_fact(&kernel, &alice, other, &alice.device);
    kernel.retain_history_candidate(&other).unwrap();

    assert_eq!(kernel.read_file_version(&reader), Ok(file_version(&first)));
    assert_eq!(kernel.read_file_version_facts(&reader).unwrap(), [&first]);
    let left = file(&kernel, &alice, vec![second.id()], 9);
    let right = file(&kernel, &alice, vec![second.id()], 10);
    for fact in [&left, &right] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let merged = file(&kernel, &alice, vec![left.id(), right.id()], 11);
    kernel.retain_history_candidate(&merged).unwrap();
    let merged_reader = kernel
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: merged.id(),
                proofs: &[],
            },
        )
        .unwrap();
    let closure = kernel.read_file_version_facts(&merged_reader).unwrap();
    let mut expected = vec![&first, &second, &left, &right, &merged];
    expected.sort_by_key(|fact| fact.id());
    assert_eq!(closure, expected);
    let latest = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(
        kernel.file_history(&latest).unwrap().current(),
        Some(merged.id())
    );

    let competing = file(&kernel, &alice, vec![], 7);
    let mut invalid = competing.original().clone();
    invalid.encrypted.header.context.profile = ProtocolProfileId::from_bytes([8; 32]);
    assert!(open_fact(&kernel, &alice, invalid).is_err());
    assert!(kernel.read_file_version(&reader).is_ok());
    kernel.retain_history_candidate(&competing).unwrap();
    assert_eq!(
        kernel.read_file_version(&reader),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.read_file_version_facts(&merged_reader),
        Err(RuleError::StaleGeneration)
    );
    assert!(matches!(
        kernel.open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[]
            }
        ),
        Err(RuleError::AmbiguousResource)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retained_metadata_is_not_a_capability_for_excluded_or_causally_ineligible_file_bytes() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let caller = alice.caller(&kernel);
    let first = file(&kernel, &alice, vec![], 1);
    let unsealed = file(&kernel, &alice, vec![first.id()], 2);
    for fact in [&first, &unsealed] {
        kernel.retain_history_candidate(fact).unwrap();
    }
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
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let smuggled = file(&kernel, &alice, vec![unsealed.id()], 3);
    let descendant = file(&kernel, &alice, vec![smuggled.id()], 4);
    for fact in [&smuggled, &descendant] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let metadata = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let local = kernel.open_local_work(&caller).unwrap();
    for fact in [&unsealed, &smuggled, &descendant] {
        kernel.preserve_work(&local, fact).unwrap();
        assert_eq!(
            kernel.read_fact(&metadata, fact.id()),
            Err(RuleError::ClosedPhase)
        );
        assert_eq!(kernel.work(&local, fact.id()), Ok(fact));
        assert!(matches!(
            kernel.open_file_read(
                &caller,
                replica_kernel::FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[]
                }
            ),
            Err(RuleError::ClosedPhase)
        ));
    }
    assert!(matches!(
        kernel.open_file_read(
            &bob.caller(&kernel),
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[]
            }
        ),
        Err(RuleError::NotAuthorized)
    ));
    let reader = kernel
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[],
            },
        )
        .unwrap();
    assert_eq!(kernel.read_file_version(&reader), Ok(file_version(&first)));
    let missing = FactId::from_object_id(ObjectId::from_bytes([5; 32]));
    assert!(matches!(
        kernel.open_file_read(&caller, replica_kernel::FileReadRequest { target: target(), version: missing, proofs: &[] }),
        Err(RuleError::MissingFact(id)) if id == missing
    ));
    let elsewhere = ResourceRef {
        resource: ResourceId::from_bytes([6; 32]),
        ..target()
    };
    assert!(matches!(
        kernel.open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: elsewhere,
                version: first.id(),
                proofs: &[]
            }
        ),
        Err(RuleError::WrongScope)
    ));
    let directory = resource_fact(
        &kernel,
        &alice,
        elsewhere.resource,
        vec![],
        ResourceMetadata::Directory(DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        }),
    );
    kernel.retain_history_candidate(&directory).unwrap();
    assert!(matches!(
        kernel.open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: elsewhere,
                version: directory.id(),
                proofs: &[]
            }
        ),
        Err(RuleError::WrongResourceKind)
    ));
    kernel.lock().unwrap();
    assert_eq!(kernel.read_file_version(&reader), Err(RuleError::Locked));
    assert_eq!(
        kernel.read_file_version_facts(&reader),
        Err(RuleError::Locked)
    );
    kernel.unlock(alice.subject(), &alice.device).unwrap();
    assert_eq!(
        kernel.read_file_version(&reader),
        Err(RuleError::StaleGeneration)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_sealed_binding_can_be_reopened_after_late_genesis_without_serving_the_competitor() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let first = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&first).unwrap();
    let seal_seal = seal_index(&kernel, DOMAIN, vec![first.id()].clone());
    let seal = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![first.id()],
        1,
    );
    apply_sealed_domain(&mut kernel, &seal, &seal_seal);
    let caller = alice.caller(&kernel);
    let reader = kernel
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[],
            },
        )
        .unwrap();
    let competing = file(&kernel, &alice, vec![], 2);
    kernel.retain_history_candidate(&competing).unwrap();
    assert_eq!(
        kernel.read_file_version(&reader),
        Err(RuleError::StaleGeneration)
    );
    let reader = kernel
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: first.id(),
                proofs: &[],
            },
        )
        .unwrap();
    assert_eq!(kernel.read_file_version(&reader), Ok(file_version(&first)));
    assert_eq!(kernel.read_file_version_facts(&reader).unwrap(), [&first]);
    kernel.retain_history_candidate(&competing).unwrap();
    assert!(kernel.read_file_version(&reader).is_ok());
    assert!(matches!(
        kernel.open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: competing.id(),
                proofs: &[]
            }
        ),
        Err(RuleError::ClosedPhase)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exporting_a_sealed_version_includes_its_verified_ancestors() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let first = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&first).unwrap();
    let second = file(&kernel, &alice, vec![first.id()], 2);
    kernel.retain_history_candidate(&second).unwrap();
    let ids = vec![first.id(), second.id()];
    let index = seal_index(&kernel, DOMAIN, ids.clone());
    let seal = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        ids,
        1,
    );
    apply_sealed_domain(&mut kernel, &seal, &index);
    let reader = kernel
        .open_file_read(
            &alice.caller(&kernel),
            replica_kernel::FileReadRequest {
                target: target(),
                version: second.id(),
                proofs: &[],
            },
        )
        .unwrap();
    let mut expected = vec![&first, &second];
    expected.sort_by_key(|fact| fact.id());
    assert_eq!(kernel.read_file_version_facts(&reader).unwrap(), expected);
}
