use protocol_crypto::DeviceSigner;
use replica_kernel::files::{DirectoryChange, OpenedResourceFact, ResourceMetadata};

use super::*;

const DIRECTORY: ResourceId = ResourceId::from_bytes([0xb2; 32]);
const FRESH: ResourceId = ResourceId::from_bytes([0xb3; 32]);

fn target(resource: ResourceId) -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource,
    }
}

fn retained_setup(
    alice: &Actor,
    bob: &Actor,
) -> (
    Kernel,
    ManagementSigningKey,
    DomainControlId,
    PhaseSecret,
    [OpenedResourceFact; 3],
) {
    let (mut kernel, manager) = setup_ready(&[alice, bob]);
    let policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let secret = phase_secret(&kernel, alice);
    let file = file(&kernel, alice, vec![], 1);
    let init = resource_fact(
        &kernel,
        alice,
        DIRECTORY,
        vec![],
        ResourceMetadata::Directory(DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        }),
    );
    let entry = resource_fact(
        &kernel,
        alice,
        DIRECTORY,
        vec![init.id()],
        ResourceMetadata::Directory(DirectoryChange::Create {
            entry: EntryId::from_bytes([1; 32]),
            name: EntryName::new("private old name").unwrap(),
            target: target(RESOURCE),
        }),
    );
    let facts = [file, init, entry];
    for fact in &facts {
        kernel.retain_history_candidate(fact).unwrap();
    }
    set_member(
        &mut kernel,
        alice,
        &manager,
        bob.user,
        Some(Role::Viewer),
        facts.iter().map(|fact| fact.id()).collect(),
        1,
    );
    make_ready(&mut kernel, alice, &manager, vec![]);
    (kernel, manager, policy, secret, facts)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn membership_and_new_keys_do_not_disclose_retained_old_metadata_before_its_grant_completes() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager, policy, secret, old) = retained_setup(&alice, &bob);
    let latest = file(&kernel, &alice, vec![old[0].id()], 2);
    let removed = resource_fact(
        &kernel,
        &alice,
        DIRECTORY,
        vec![old[2].id()],
        ResourceMetadata::Directory(DirectoryChange::Remove {
            entry: EntryId::from_bytes([1; 32]),
            observed: CanonicalSet::new(vec![old[2].id()]),
        }),
    );
    let fresh = resource_fact(
        &kernel,
        &alice,
        FRESH,
        vec![],
        ResourceMetadata::File(replica_kernel::files::FileVersion {
            write_policy: Some(ResourceWritePolicy::DomainEditors),
            ..file_version(&latest).clone()
        }),
    );
    for fact in [&latest, &removed, &fresh] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let bob_caller = bob.caller(&kernel);
    let reader = kernel
        .open_read(&bob_caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel.read_fact(&reader, old[0].id()),
        Err(RuleError::NotAuthorized)
    );
    assert!(matches!(
        kernel.open_file_read(
            &bob_caller,
            replica_kernel::FileReadRequest {
                target: target(RESOURCE),
                version: old[0].id(),
                proofs: &[]
            }
        ),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(kernel.file_history(&reader), Err(RuleError::NotAuthorized));
    let directory = kernel
        .open_read(&bob_caller, DOMAIN, DIRECTORY, &[])
        .unwrap();
    assert_eq!(
        kernel.directory_view(&directory),
        Err(RuleError::NotAuthorized)
    );
    // The restriction is source-specific, not a domain-wide read embargo.
    let version = kernel
        .open_file_read(
            &bob_caller,
            replica_kernel::FileReadRequest {
                target: target(RESOURCE),
                version: latest.id(),
                proofs: &[],
            },
        )
        .unwrap();
    assert_eq!(
        kernel.read_file_version(&version),
        Ok(file_version(&latest))
    );
    // Reading a new version's bytes does not disclose its old signed parents.
    assert_eq!(
        kernel.read_file_version_facts(&version),
        Err(RuleError::NotAuthorized)
    );
    let unrelated = kernel
        .open_file_read(
            &bob_caller,
            replica_kernel::FileReadRequest {
                target: target(FRESH),
                version: fresh.id(),
                proofs: &[],
            },
        )
        .unwrap();
    assert!(kernel.read_file_version(&unrelated).is_ok());
    assert_eq!(
        kernel.read_file_version_facts(&unrelated).unwrap(),
        [&fresh]
    );
    let grant = prepare(&kernel, &alice, &bob, policy, &secret);
    let record = ControlRecord::sign(
        request(&kernel, &alice, grant),
        alice.reference(&kernel),
        &manager,
    )
    .unwrap();
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    let proofs = [(
        control,
        protocol_types::seal::HistorySealIndex::empty(DOMAIN).prove(RESOURCE),
    )];
    for actor in [&alice, &bob] {
        let caller = actor.caller(&kernel);
        let reader = kernel
            .open_read(&caller, DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert_eq!(
            kernel.read_fact(&reader, old[0].id()).is_ok(),
            actor.user == alice.user
        );
    }
    kernel
        .finish_domain(
            DOMAIN,
            control,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert_eq!(
        kernel.read_file_version(&version),
        Err(RuleError::StaleGeneration)
    );
    let reader = kernel
        .open_read(&bob_caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(kernel.read_fact(&reader, old[0].id()), Ok(&old[0]));
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        &[old[0].id(), latest.id()]
    );
    let version = kernel
        .open_file_read(
            &bob_caller,
            replica_kernel::FileReadRequest {
                target: target(RESOURCE),
                version: latest.id(),
                proofs: &[],
            },
        )
        .unwrap();
    let mut expected = vec![&old[0], &latest];
    expected.sort_by_key(|fact| fact.id());
    assert_eq!(kernel.read_file_version_facts(&version).unwrap(), expected);
    let directory = kernel
        .open_read(&bob_caller, DOMAIN, DIRECTORY, &[])
        .unwrap();
    let view = kernel.directory_view(&directory).unwrap();
    assert_eq!(view.entries().len(), 1);
    assert!(view.entries()[0].is_removed());
    assert_eq!(
        kernel.read_file_version(
            &kernel
                .open_file_read(
                    &bob_caller,
                    replica_kernel::FileReadRequest {
                        target: target(RESOURCE),
                        version: old[0].id(),
                        proofs: &[]
                    }
                )
                .unwrap()
        ),
        Ok(file_version(&old[0]))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_rebuilds_disclosure_from_only_completed_selected_grants() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for share_history in [false, true] {
        let (mut kernel, manager, policy, secret, old) = retained_setup(&alice, &bob);
        let grant = prepare(&kernel, &alice, &bob, policy, &secret);
        let caller = alice.caller(&kernel);
        let other = kernel
            .plan_history_key_grant(
                &caller,
                DOMAIN,
                policy,
                &CanonicalSet::new(vec![alice.user]),
                IntentNonce::from_bytes([0x73; 32]),
            )
            .unwrap();
        let other = kernel
            .prepare_history_key_grant(&caller, &other, &secret, &mut Entropy(0x74))
            .unwrap();
        let records: Vec<_> = [grant, other]
            .into_iter()
            .map(|grant| {
                ControlRecord::sign(
                    request(&kernel, &alice, grant),
                    alice.reference(&kernel),
                    &manager,
                )
                .unwrap()
            })
            .collect();
        let mut ids = Vec::new();
        for record in records {
            ids.push(apply_domain(&mut kernel, &record));
        }
        assert!(matches!(
            kernel.open_read(&bob.caller(&kernel), DOMAIN, RESOURCE, &[]),
            Err(RuleError::ControlFork)
        ));
        let fresh =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x90))
                .unwrap();
        let selected = ids[usize::from(!share_history)];
        let restore = recovery(&kernel, &alice, selected, &fresh, 5);
        kernel.recover_domain(&restore).unwrap();
        // Reobserving completion of the excluded branch cannot repopulate
        // the selected projection, even though its evidence remains retained.
        kernel
            .finish_domain(
                DOMAIN,
                ids[0],
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            )
            .unwrap();
        let reader = kernel
            .open_read(&bob.caller(&kernel), DOMAIN, RESOURCE, &[])
            .unwrap();
        assert_eq!(
            kernel.read_fact(&reader, old[0].id()).is_ok(),
            share_history
        );
        let reader = kernel
            .open_read(&alice.caller(&kernel), DOMAIN, RESOURCE, &[])
            .unwrap();
        assert_eq!(kernel.read_fact(&reader, old[0].id()), Ok(&old[0]));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn new_device_cuts_invalidate_handles_not_the_users_completed_history_disclosure() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager, policy, secret, old) = retained_setup(&alice, &bob);
    let grant = prepare(&kernel, &alice, &bob, policy, &secret);
    let record = ControlRecord::sign(
        request(&kernel, &alice, grant),
        alice.reference(&kernel),
        &manager,
    )
    .unwrap();
    let control = apply_domain(&mut kernel, &record);
    let handle = kernel
        .open_file_read(
            &bob.caller(&kernel),
            replica_kernel::FileReadRequest {
                target: target(RESOURCE),
                version: old[0].id(),
                proofs: &[],
            },
        )
        .unwrap();
    let device = DeviceSigningKey::generate(&mut Entropy(0x80)).unwrap();
    let enrolled = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(bob.user, &device, 0x81)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        5,
    );
    kernel.observe_user(&enrolled).unwrap();
    assert_eq!(
        kernel.read_file_version(&handle),
        Err(RuleError::StaleGeneration)
    );
    // Additive enrollment invalidates held handles, but does not stall existing
    // recipients or publication; the newly enrolled device still needs a grant.
    kernel
        .open_history_key_publication(&alice.caller(&kernel), DOMAIN, control)
        .unwrap();
    let subject = Subject {
        user: bob.user,
        device: device.device_id(),
    };
    let caller = kernel.authenticate(subject, &device).unwrap();
    assert!(matches!(
        kernel.open_historical_phase_secret_handle(&caller, DOMAIN, control),
        Err(RuleError::NotAuthorized)
    ));
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(kernel.read_fact(&reader, old[0].id()), Ok(&old[0]));
    let handle = kernel
        .open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(RESOURCE),
                version: old[0].id(),
                proofs: &[],
            },
        )
        .unwrap();
    assert_eq!(kernel.read_file_version(&handle), Ok(file_version(&old[0])));
    // Retiring Bob's originally granted device (with management handoff to the
    // new device) immediately stalls the history grant.
    let next_bob_manager =
        ManagementSigningKey::generate(ControlScope::User(bob.user), &mut Entropy(0x82)).unwrap();
    let retired = user_record(
        &bob,
        protocol_types::UserControlId::from_object_id(enrolled.object_id()),
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![bob.device.device_id()]),
            next_manager: Some(Appointment::new(1, subject, &next_bob_manager).unwrap()),
        },
        6,
    );
    kernel.observe_user(&retired).unwrap();
    assert!(matches!(
        kernel.open_history_key_publication(&alice.caller(&kernel), DOMAIN, control),
        Err(RuleError::StaleGeneration)
    ));
}
