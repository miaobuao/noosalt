use std::collections::BTreeMap;

use protocol_crypto::{CryptoError, DeviceSigner, DeviceSigningKey, ManagementSigningKey};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::files::{DirectoryChange, OpenedResourceFact, ResourceFact, ResourceMetadata};
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

const DIRECTORY: ResourceId = ResourceId::from_bytes([0xb2; 32]);
const TARGET: ResourceRef = ResourceRef {
    domain: DOMAIN,
    resource: RESOURCE,
};
const DELIVERY_ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

fn entry(id: u8) -> EntryId {
    EntryId::from_bytes([id; 32])
}

fn name(value: &str) -> EntryName {
    EntryName::new(value).unwrap()
}

fn create(id: u8, value: &str, target: ResourceRef) -> DirectoryChange {
    DirectoryChange::Create {
        entry: entry(id),
        name: name(value),
        target,
    }
}

fn rename(id: u8, observed: Vec<FactId>, value: &str) -> DirectoryChange {
    DirectoryChange::Rename {
        entry: entry(id),
        observed: CanonicalSet::new(observed),
        name: name(value),
    }
}

fn remove(id: u8, observed: Vec<FactId>) -> DirectoryChange {
    DirectoryChange::Remove {
        entry: entry(id),
        observed: CanonicalSet::new(observed),
    }
}

fn directory(
    kernel: &Kernel,
    actor: &Actor,
    resource: ResourceId,
    parents: Vec<FactId>,
    change: DirectoryChange,
) -> OpenedResourceFact {
    resource_fact(
        kernel,
        actor,
        resource,
        parents,
        ResourceMetadata::Directory(change),
    )
}

fn admit(kernel: &mut Kernel, actor: &Actor, fact: &OpenedResourceFact) {
    let prepared = kernel
        .prepare_admission(&actor.caller(kernel), fact)
        .unwrap();
    assert_eq!(kernel.commit_admission(prepared), Ok(fact.id()));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn directory_preparation_tips_and_current_seal_follow_the_qualified_history() {
    let alice = Actor::new(10);
    let outsider = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &outsider]);
    let mut users = vec![alice.user, outsider.user];
    users.sort();
    assert_eq!(kernel.user_ids(), users);
    assert_eq!(kernel.domain_ids(), vec![DOMAIN]);

    let caller = alice.caller(&kernel);
    let target = ResourceRef {
        domain: DOMAIN,
        resource: DIRECTORY,
    };
    let reader = kernel.open_read(&caller, DOMAIN, DIRECTORY, &[]).unwrap();
    assert!(
        kernel
            .directory_tips(&reader)
            .unwrap()
            .as_slice()
            .is_empty()
    );
    assert!(
        kernel
            .current_seal_index(&caller, DOMAIN)
            .unwrap()
            .claims()
            .is_empty()
    );
    assert_eq!(
        kernel.current_seal_index(&outsider.caller(&kernel), DOMAIN),
        Err(RuleError::NotAuthorized)
    );
    let secret = phase_secret(&kernel, &alice);
    assert!(matches!(
        kernel.prepare_directory_admission(
            &caller,
            target,
            ProtocolProfileId::from_bytes([0xff; 32]),
            CanonicalSet::new(vec![]),
            DirectoryChange::Initialize {
                write_policy: ResourceWritePolicy::DomainEditors,
            },
            &secret,
            &alice.device,
            &mut Entropy(1),
        ),
        Err(RuleError::WrongScope)
    ));
    let initial = kernel
        .prepare_directory_admission(
            &caller,
            target,
            PROFILE,
            CanonicalSet::new(vec![]),
            DirectoryChange::Initialize {
                write_policy: ResourceWritePolicy::DomainEditors,
            },
            &secret,
            &alice.device,
            &mut Entropy(2),
        )
        .unwrap();
    let initial = kernel.commit_admission(initial).unwrap();
    let created = kernel
        .prepare_directory_admission(
            &caller,
            target,
            PROFILE,
            CanonicalSet::new(vec![initial]),
            create(1, "old", TARGET),
            &secret,
            &alice.device,
            &mut Entropy(3),
        )
        .unwrap();
    let created = kernel.commit_admission(created).unwrap();
    let mut branches = Vec::new();
    for (seed, change) in [
        (4, rename(1, vec![created], "new")),
        (5, remove(1, vec![created])),
    ] {
        let prepared = kernel
            .prepare_directory_admission(
                &caller,
                target,
                PROFILE,
                CanonicalSet::new(vec![created]),
                change,
                &secret,
                &alice.device,
                &mut Entropy(seed),
            )
            .unwrap();
        branches.push(kernel.commit_admission(prepared).unwrap());
    }
    assert_eq!(
        kernel.directory_tips(&reader).unwrap(),
        CanonicalSet::new(branches.clone())
    );
    let mut all = vec![initial, created];
    all.extend(branches);
    let index = kernel.current_seal_index(&caller, DOMAIN).unwrap();
    assert_eq!(
        index.claims().get(&DIRECTORY),
        Some(&CanonicalSet::new(all.clone()))
    );
    make_ready(&mut kernel, &alice, &manager, all);
    let caller = alice.caller(&kernel);
    assert!(
        kernel
            .current_seal_index(&caller, DOMAIN)
            .unwrap()
            .claims()
            .is_empty()
    );
    assert_eq!(
        kernel.directory_tips(&reader),
        Err(RuleError::StaleGeneration)
    );
    kernel.lock().unwrap();
    assert!(kernel.current_seal_index(&caller, DOMAIN).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn concurrent_renames_and_removal_preserve_unobserved_names_in_every_delivery_order() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut template, manager) = setup(&[&alice, &bob]);
    let grant = domain_record(
        &template,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut template, &grant);
    make_ready(&mut template, &alice, &manager, vec![]);
    let init = directory(
        &template,
        &alice,
        DIRECTORY,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let base = directory(
        &template,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(1, "old", TARGET),
    );
    let first = directory(
        &template,
        &alice,
        DIRECTORY,
        vec![base.id()],
        rename(1, vec![base.id()], "desktop"),
    );
    let second = directory(
        &template,
        &bob,
        DIRECTORY,
        vec![base.id()],
        rename(1, vec![base.id()], "mobile"),
    );
    let deletion = directory(
        &template,
        &bob,
        DIRECTORY,
        vec![base.id()],
        remove(1, vec![base.id()]),
    );
    let updates = [&first, &second, &deletion];
    let mut expected = None;

    for order in DELIVERY_ORDERS {
        let (mut kernel, _) = setup(&[&alice, &bob]);
        apply_domain(&mut kernel, &grant);
        make_ready(&mut kernel, &alice, &manager, vec![]);
        admit(&mut kernel, &alice, &init);
        admit(&mut kernel, &alice, &base);
        let reader = kernel
            .open_read(&alice.caller(&kernel), DOMAIN, DIRECTORY, &[])
            .unwrap();
        for update in order {
            let fact = updates[update];
            kernel.retain_history_candidate(fact).unwrap();
            assert_eq!(kernel.retain_history_candidate(fact), Ok(fact.id()));
        }
        let view = kernel.directory_view(&reader).unwrap();
        assert_eq!(view.entry(entry(1)).unwrap().unwrap().target(), TARGET);
        assert_eq!(
            view.entry(entry(1)).unwrap().unwrap().versions(),
            &BTreeMap::from([(first.id(), name("desktop")), (second.id(), name("mobile")),])
        );
        assert_eq!(view.resolve_name(&name("old")), Ok(None));
        assert_eq!(&view, expected.get_or_insert_with(|| view.clone()));

        // Explicitly observing both live names resolves this entry, not any
        // other entry or the target's file history.
        let resolution = directory(
            &kernel,
            &alice,
            DIRECTORY,
            vec![first.id(), second.id(), deletion.id()],
            rename(1, vec![first.id(), second.id()], "chosen"),
        );
        admit(&mut kernel, &alice, &resolution);
        let resolved = kernel.directory_view(&reader).unwrap();
        assert_eq!(
            resolved.entry(entry(1)).unwrap().unwrap().versions(),
            &BTreeMap::from([(resolution.id(), name("chosen"))])
        );
        let deletion = directory(
            &kernel,
            &alice,
            DIRECTORY,
            vec![resolution.id()],
            remove(1, vec![resolution.id()]),
        );
        admit(&mut kernel, &alice, &deletion);
        let removed = kernel.directory_view(&reader).unwrap();
        let removed = removed.entry(entry(1)).unwrap().unwrap();
        assert!(removed.is_removed());
        assert_eq!(removed.target(), TARGET);
        assert_eq!(removed.creation(), base.id());
        assert_eq!(kernel.read_fact(&reader, base.id()).unwrap(), &base);
        assert_eq!(view.entry(entry(1)).unwrap().unwrap().versions().len(), 2);
        let restored = directory(
            &kernel,
            &alice,
            DIRECTORY,
            vec![deletion.id()],
            create(3, "recovered", removed.target()),
        );
        admit(&mut kernel, &alice, &restored);
        let restored = kernel.directory_view(&reader).unwrap();
        assert!(restored.entry(entry(1)).unwrap().unwrap().is_removed());
        assert_eq!(restored.entry(entry(3)).unwrap().unwrap().target(), TARGET);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn same_names_and_colliding_entry_ids_never_select_an_arrival_winner() {
    let alice = Actor::new(10);
    let (template, manager) = setup(&[&alice]);
    let init = directory(
        &template,
        &alice,
        DIRECTORY,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let first = directory(
        &template,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(1, "report", TARGET),
    );
    let second = directory(
        &template,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(2, "report", TARGET),
    );
    let collision = directory(
        &template,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(
            1,
            "report",
            ResourceRef {
                domain: DOMAIN,
                resource: DIRECTORY,
            },
        ),
    );
    let updates = [&first, &second, &collision];
    let mut expected = None;
    for order in DELIVERY_ORDERS {
        let (mut kernel, _) = setup(&[&alice]);
        kernel.retain_history_candidate(&init).unwrap();
        for update in order {
            kernel.retain_history_candidate(updates[update]).unwrap();
        }
        let reader = kernel
            .open_read(&alice.caller(&kernel), DOMAIN, DIRECTORY, &[])
            .unwrap();
        let view = kernel.directory_view(&reader).unwrap();
        assert_eq!(view.entries().len(), 3);
        assert_eq!(
            view.resolve_name(&name("report")),
            Err(RuleError::AmbiguousEntry)
        );
        assert_eq!(view.entry(entry(1)), Err(RuleError::AmbiguousEntry));
        assert_eq!(
            view.entry(entry(2)).unwrap().unwrap().creation(),
            second.id()
        );
        assert_eq!(&view, expected.get_or_insert_with(|| view.clone()));

        let cross_creation = directory(
            &kernel,
            &alice,
            DIRECTORY,
            vec![first.id(), collision.id()],
            rename(1, vec![first.id(), collision.id()], "cannot retarget"),
        );
        assert_eq!(
            kernel.retain_history_candidate(&cross_creation),
            Err(RuleError::InvalidDirectoryMetadata)
        );
        let seal_seal = seal_index(
            &kernel,
            DOMAIN,
            vec![init.id(), first.id(), second.id(), collision.id()],
        );
        let seal = domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::Seal,
            vec![init.id(), first.id(), second.id(), collision.id()],
            1,
        );
        apply_sealed_domain(&mut kernel, &seal, &seal_seal);
        let reader = kernel
            .open_read(&alice.caller(&kernel), DOMAIN, DIRECTORY, &[])
            .unwrap();
        assert_eq!(kernel.directory_view(&reader).unwrap(), view);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn entry_observations_must_be_live_causal_and_bound_to_one_creation() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup(&[&alice]);
    let init = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let base = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(1, "old", TARGET),
    );
    let unrelated = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(2, "other", TARGET),
    );
    let renamed = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![base.id()],
        rename(1, vec![base.id()], "new"),
    );
    let deleted = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![renamed.id()],
        remove(1, vec![renamed.id()]),
    );
    for fact in [&init, &base, &unrelated, &renamed, &deleted] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    let reader = kernel
        .open_read(&alice.caller(&kernel), DOMAIN, DIRECTORY, &[])
        .unwrap();
    let before = kernel.directory_view(&reader).unwrap();
    let invalid = [
        (
            vec![init.id()],
            DirectoryChange::Initialize {
                write_policy: ResourceWritePolicy::DomainEditors,
            },
        ),
        (vec![], create(3, "no genesis", TARGET)),
        (vec![init.id()], rename(1, vec![base.id()], "not observed")),
        (vec![base.id()], rename(1, vec![], "no versions")),
        (vec![base.id()], remove(1, vec![])),
        (vec![base.id()], rename(2, vec![base.id()], "wrong entry")),
        (
            vec![base.id()],
            rename(1, vec![unrelated.id()], "not ancestor"),
        ),
        (vec![renamed.id()], rename(1, vec![base.id()], "stale name")),
        (
            vec![deleted.id()],
            rename(1, vec![deleted.id()], "tombstone"),
        ),
        (
            vec![deleted.id()],
            rename(1, vec![renamed.id()], "resurrection"),
        ),
        (vec![deleted.id()], create(1, "reused id", TARGET)),
    ];
    for (parents, change) in invalid {
        let fact = directory(&kernel, &alice, DIRECTORY, parents, change);
        assert_eq!(
            kernel.retain_history_candidate(&fact),
            Err(RuleError::InvalidDirectoryMetadata)
        );
    }
    let file = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&file).unwrap();
    let wrong_kind = directory(
        &kernel,
        &alice,
        RESOURCE,
        vec![file.id()],
        create(3, "wrong kind", TARGET),
    );
    let wrong_resource = directory(
        &kernel,
        &alice,
        ResourceId::from_bytes([0xb3; 32]),
        vec![base.id()],
        remove(1, vec![base.id()]),
    );
    for fact in [&wrong_kind, &wrong_resource] {
        assert_eq!(
            kernel.retain_history_candidate(fact),
            Err(RuleError::InvalidResourceMetadata)
        );
    }
    let missing = FactId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    let waiting = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![missing],
        remove(1, vec![base.id()]),
    );
    assert_eq!(
        kernel.retain_history_candidate(&waiting),
        Err(RuleError::MissingFact(missing))
    );

    for changed in [
        create(3, "old", TARGET),
        create(1, "tampered", TARGET),
        create(
            1,
            "old",
            ResourceRef {
                domain: DOMAIN,
                resource: DIRECTORY,
            },
        ),
        remove(1, vec![init.id()]),
    ] {
        let mut forged = base.original().clone();
        forged.encrypted = protocol_crypto::seal_fact_metadata(
            &phase_secret(&kernel, &alice),
            base.body().context(),
            &ResourceMetadata::Directory(changed).to_canonical_bytes(),
            &mut Entropy(0x92),
        )
        .unwrap();
        assert_ne!(forged.id(), base.id());
        assert_eq!(
            open_fact(&kernel, &alice, forged),
            Err(RuleError::Crypto(CryptoError::InvalidSignature))
        );
    }
    assert_eq!(kernel.directory_view(&reader).unwrap(), before);
    let unclosed = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![base.id()],
        1,
    );
    let control = kernel.observe_domain(DOMAIN, &unclosed).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, control, &seal_facts(&[&base])),
        Err(RuleError::NonClosedSeal)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn directories_and_files_share_exact_seals_and_revocation_barriers() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &grant);
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let file = file(&kernel, &alice, vec![], 1);
    let init = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let base = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(1, "base", TARGET),
    );
    for fact in [&file, &init, &base] {
        admit(&mut kernel, &alice, fact);
    }
    let bob_caller = bob.caller(&kernel);
    let bob_caller_work = kernel.open_local_work(&bob_caller).unwrap();
    let old_reader = kernel
        .open_read(&bob_caller, DOMAIN, DIRECTORY, &[])
        .unwrap();
    let early_competing = resource_fact(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        file.body().metadata.clone(),
    );
    kernel.retain_history_candidate(&early_competing).unwrap();
    assert_eq!(
        kernel.directory_view(&old_reader),
        Err(RuleError::AmbiguousResource)
    );
    assert_eq!(
        kernel.file_history(&old_reader),
        Err(RuleError::AmbiguousResource)
    );
    let offline = directory(
        &kernel,
        &bob,
        DIRECTORY,
        vec![base.id()],
        rename(1, vec![base.id()], "offline"),
    );
    kernel.preserve_work(&bob_caller_work, &offline).unwrap();
    let prepared = kernel.prepare_admission(&bob_caller, &offline).unwrap();
    let missing = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![base.id()],
        create(2, "missing", TARGET),
    );
    let revoke_seal = seal_facts(&[&file, &init, &base, &missing]);
    let revoke = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        &revoke_seal,
        2,
    );
    let control = kernel.observe_domain(DOMAIN, &revoke).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, control, &revoke_seal),
        Err(RuleError::MissingFact(missing.id()))
    );
    assert_eq!(
        kernel.directory_view(&old_reader),
        Err(RuleError::StaleGeneration)
    );
    assert!(matches!(
        kernel.open_read(&bob_caller, DOMAIN, DIRECTORY, &[]),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(
        kernel.commit_admission(prepared),
        Err(RuleError::StaleGeneration)
    );
    assert!(matches!(
        kernel.open_read(&alice.caller(&kernel), DOMAIN, DIRECTORY, &[]),
        Err(RuleError::WaitingSeal)
    ));
    let proofs = [(control, revoke_seal.prove(DIRECTORY))];
    assert!(matches!(
        kernel.open_read(&alice.caller(&kernel), DOMAIN, DIRECTORY, &proofs),
        Err(RuleError::MissingFact(id)) if id == missing.id()
    ));
    kernel.retain_history_candidate(&missing).unwrap();
    kernel.finish_domain(DOMAIN, control, &revoke_seal).unwrap();

    // Historical validity does not grant current membership or reopen a phase.
    kernel.retain_history_candidate(&offline).unwrap();
    assert_eq!(
        kernel.work_disposition(&bob_caller_work, offline.id()),
        Ok(WorkDisposition::LocalOnly)
    );
    assert_eq!(
        kernel.work(&bob_caller_work, offline.id()).unwrap(),
        &offline
    );
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let descendant = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![offline.id()],
        rename(1, vec![offline.id()], "backfill"),
    );
    assert!(matches!(
        kernel.prepare_admission(&alice.caller(&kernel), &descendant),
        Err(RuleError::ClosedPhase)
    ));
    kernel.retain_history_candidate(&descendant).unwrap();
    let reader = kernel
        .open_read(&alice.caller(&kernel), DOMAIN, DIRECTORY, &[])
        .unwrap();
    let view = kernel.directory_view(&reader).unwrap();
    assert_eq!(
        view.entry(entry(1)).unwrap().unwrap().versions(),
        &BTreeMap::from([(base.id(), name("base"))])
    );
    assert_eq!(view.entries().len(), 2);
    assert_eq!(
        kernel.read_fact(&reader, offline.id()),
        Err(RuleError::ClosedPhase)
    );
    let file_reader = kernel
        .open_read(&alice.caller(&kernel), DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel.file_history(&file_reader).unwrap().versions(),
        [file.id()]
    );

    let competing = resource_fact(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        file.body().metadata.clone(),
    );
    kernel.retain_history_candidate(&competing).unwrap();
    assert_eq!(
        kernel.file_history(&reader),
        Err(RuleError::WrongResourceKind)
    );
    assert_eq!(kernel.directory_view(&reader).unwrap(), view);
    let bad_seal = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![competing.id()],
        3,
    );
    let control = kernel.observe_domain(DOMAIN, &bad_seal).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, control, &seal_facts(&[&competing])),
        Err(RuleError::InvalidResourceMetadata)
    );
    assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(base.id()));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn directory_snapshots_and_references_are_not_read_or_edit_capabilities() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup(&[&alice, &bob]);
    let private_domain = AccessDomainId::from_bytes([0xa1; 32]);
    let private_manager =
        ManagementSigningKey::generate(ControlScope::Domain(private_domain), &mut Entropy(0xe1))
            .unwrap();
    let genesis = DomainGenesis::sign(
        private_domain,
        bob.reference(&kernel),
        Appointment::new(0, bob.subject(), &private_manager).unwrap(),
        bob.reference(&kernel),
        protocol_crypto::DomainIndexKey::from_bytes(private_domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &bob.device,
    )
    .unwrap();
    kernel
        .create_domain(&bob.caller(&kernel), &genesis)
        .unwrap();
    make_ready_in(&mut kernel, &bob, &private_manager, private_domain, vec![]);
    let mut private = file(&kernel, &alice, vec![], 1).body().clone();
    private.domain = private_domain;
    private.author = bob.reference(&kernel);
    private.policy = kernel
        .authority(private_domain)
        .unwrap()
        .current_control()
        .unwrap();
    let ResourceMetadata::File(version) = &mut private.metadata else {
        unreachable!()
    };
    version.content = content_in(private_domain, ObjectId::from_bytes([1; 32]), u64::MAX);
    let private = seal_fact(&kernel, &bob, private, &bob.device);
    admit(&mut kernel, &bob, &private);

    let private_target = ResourceRef {
        domain: private_domain,
        resource: RESOURCE,
    };
    let init = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let link = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(1, "private", private_target),
    );
    let cycle = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![link.id()],
        create(
            2,
            "self",
            ResourceRef {
                domain: DOMAIN,
                resource: DIRECTORY,
            },
        ),
    );
    for fact in [&init, &link, &cycle] {
        admit(&mut kernel, &alice, fact);
    }
    let caller = alice.caller(&kernel);
    let reader = kernel.open_read(&caller, DOMAIN, DIRECTORY, &[]).unwrap();
    let snapshot = kernel.directory_view(&reader).unwrap();
    assert_eq!(snapshot.entries().len(), 2);
    assert_eq!(
        snapshot
            .resolve_name(&name("private"))
            .unwrap()
            .unwrap()
            .target(),
        private_target
    );
    assert!(matches!(
        kernel.open_read(&caller, private_domain, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(
        kernel.read_fact(&reader, private.id()),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        kernel.file_history(&reader),
        Err(RuleError::WrongResourceKind)
    );
    let private_reader = kernel
        .open_read(&bob.caller(&kernel), private_domain, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel.directory_view(&private_reader),
        Err(RuleError::WrongResourceKind)
    );
    let absent = kernel
        .open_read(&caller, DOMAIN, ResourceId::from_bytes([0xff; 32]), &[])
        .unwrap();
    assert!(kernel.directory_view(&absent).unwrap().entries().is_empty());
    let other = Kernel::new(&mut Entropy(0xf1)).unwrap();
    assert_eq!(
        other.directory_view(&reader),
        Err(RuleError::StaleGeneration)
    );

    let attempted = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![cycle.id()],
        create(3, "no authority", TARGET),
    );
    let mut attempted = attempted.body().clone();
    attempted.author = bob.reference(&kernel);
    let attempted = seal_fact(&kernel, &alice, attempted, &bob.device);
    assert!(matches!(
        kernel.prepare_admission(&bob.caller(&kernel), &attempted),
        Err(RuleError::NotAuthorized)
    ));
    let update = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![cycle.id()],
        rename(1, vec![link.id()], "renamed"),
    );
    let prepared = kernel.prepare_admission(&caller, &update).unwrap();
    kernel.lock().unwrap();
    assert_eq!(kernel.directory_view(&reader), Err(RuleError::Locked));
    let unlocked = kernel.unlock(alice.subject(), &alice.device).unwrap();
    assert_eq!(
        kernel.directory_view(&reader),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.commit_admission(prepared),
        Err(RuleError::StaleGeneration)
    );
    let fresh = kernel.open_read(&unlocked, DOMAIN, DIRECTORY, &[]).unwrap();
    assert_eq!(kernel.directory_view(&fresh).unwrap(), snapshot);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn moving_references_uses_two_resource_scoped_changes_without_changing_file_identity() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let destination = ResourceId::from_bytes([0xb3; 32]);
    let file = file(&kernel, &alice, vec![], 1);
    let source_init = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let target_init = directory(
        &kernel,
        &alice,
        destination,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let source = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![source_init.id()],
        create(1, "file", TARGET),
    );
    for fact in [&file, &source_init, &target_init, &source] {
        admit(&mut kernel, &alice, fact);
    }
    let caller = alice.caller(&kernel);
    let source_reader = kernel.open_read(&caller, DOMAIN, DIRECTORY, &[]).unwrap();
    let target_reader = kernel.open_read(&caller, DOMAIN, destination, &[]).unwrap();
    let target = directory(
        &kernel,
        &alice,
        destination,
        vec![target_init.id()],
        create(2, "moved", TARGET),
    );
    admit(&mut kernel, &alice, &target);
    let before_removal = kernel.directory_view(&source_reader).unwrap();
    assert!(
        !before_removal
            .entry(entry(1))
            .unwrap()
            .unwrap()
            .is_removed()
    );
    assert_eq!(
        kernel
            .directory_view(&target_reader)
            .unwrap()
            .entry(entry(2))
            .unwrap()
            .unwrap()
            .target(),
        TARGET
    );

    let wrong_parent = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![target.id()],
        remove(1, vec![source.id()]),
    );
    assert_eq!(
        kernel.retain_history_candidate(&wrong_parent),
        Err(RuleError::InvalidResourceMetadata)
    );
    let removal = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![source.id()],
        remove(1, vec![source.id()]),
    );
    admit(&mut kernel, &alice, &removal);
    assert!(
        kernel
            .directory_view(&source_reader)
            .unwrap()
            .entry(entry(1))
            .unwrap()
            .unwrap()
            .is_removed()
    );
    let file_reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(
        kernel.file_history(&file_reader).unwrap().versions(),
        [file.id()]
    );
    assert_eq!(kernel.read_fact(&file_reader, file.id()).unwrap(), &file);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn space_header_validates_deterministic_binding_and_converges_concurrent_renames() {
    let alice = Actor::new(10);
    let bob = Actor::new(20);
    let space = SpaceId::from_bytes([0x51; 32]);
    let domain = space.default_domain();
    let root = space.root_directory();

    let mut base_kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
    for actor in [&alice, &bob] {
        base_kernel.add_identity(actor.identity()).unwrap();
    }
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(domain), &mut Entropy(0xe0)).unwrap();
    let appointment = Appointment::new(0, alice.subject(), &manager).unwrap();
    let genesis = DomainGenesis::sign(
        domain,
        alice.reference(&base_kernel),
        appointment,
        alice.reference(&base_kernel),
        protocol_crypto::DomainIndexKey::from_bytes(domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &alice.device,
    )
    .unwrap();
    base_kernel
        .create_domain(&alice.caller(&base_kernel), &genesis)
        .unwrap();
    make_ready_in(&mut base_kernel, &alice, &manager, domain, vec![]);
    let bob_member = Request {
        scope: ControlScope::Domain(domain),
        predecessor: base_kernel
            .authority(domain)
            .unwrap()
            .current_control()
            .unwrap(),
        term: base_kernel
            .authority(domain)
            .unwrap()
            .manager()
            .unwrap()
            .term,
        requester: alice.reference(&base_kernel),
        nonce: IntentNonce::from_bytes([1; 32]),
        action: DomainProposal {
            change: DomainChange::SetMember {
                user: bob.user,
                role: Some(Role::Editor),
            },
            seal: protocol_types::seal::HistorySeal::empty(domain),
        },
    };
    let bob_record = ControlRecord::sign(
        SignedRequest::sign(bob_member, &alice.device).unwrap(),
        alice.reference(&base_kernel),
        &manager,
    )
    .unwrap();
    let bob_id = base_kernel.observe_domain(domain, &bob_record).unwrap();
    base_kernel
        .finish_domain(
            domain,
            bob_id,
            &protocol_types::seal::HistorySealIndex::empty(domain),
        )
        .unwrap();
    make_ready_in(&mut base_kernel, &alice, &manager, domain, vec![]);

    let seal_with = |k: &Kernel,
                     actor: &Actor,
                     resource: ResourceId,
                     parents: Vec<FactId>,
                     change: DirectoryChange,
                     seed: u8| {
        let policy = k.authority(domain).unwrap().current_control().unwrap();
        let source = k.historical_phase_secret_source(domain, policy).unwrap();
        let secret = k
            .open_current_phase_secret(&actor.caller(k), domain, &actor.receiving)
            .unwrap();
        let fact = ResourceFact {
            domain,
            resource,
            profile: PROFILE,
            author: actor.reference(k),
            policy,
            parents: CanonicalSet::new(parents),
            metadata: ResourceMetadata::Directory(change),
            write_grant: None,
        };
        OpenedResourceFact::seal(fact, source, &secret, &actor.device, &mut Entropy(seed)).unwrap()
    };

    // Wrong domain or wrong resource or non-empty parents must fail.
    let wrong_resource = seal_with(
        &base_kernel,
        &alice,
        ResourceId::from_bytes([0x52; 32]),
        vec![],
        DirectoryChange::InitializeSpace {
            space,
            name: name("Wrong"),
            write_policy: ResourceWritePolicy::DomainEditors,
        },
        1,
    );
    assert!(matches!(
        base_kernel.prepare_admission(&alice.caller(&base_kernel), &wrong_resource),
        Err(RuleError::InvalidDirectoryMetadata)
    ));
    let space_init = seal_with(
        &base_kernel,
        &alice,
        root,
        vec![],
        DirectoryChange::InitializeSpace {
            space,
            name: name("Shared"),
            write_policy: ResourceWritePolicy::DomainEditors,
        },
        3,
    );
    let alice_rename = seal_with(
        &base_kernel,
        &alice,
        root,
        vec![space_init.id()],
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![space_init.id()]),
            name: name("Alpha"),
        },
        5,
    );
    let bob_rename = seal_with(
        &base_kernel,
        &bob,
        root,
        vec![space_init.id()],
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![space_init.id()]),
            name: name("Beta"),
        },
        6,
    );
    let child_entry = seal_with(
        &base_kernel,
        &alice,
        root,
        vec![space_init.id()],
        create(1, "doc", TARGET),
        7,
    );
    let bad_reuse = seal_with(
        &base_kernel,
        &alice,
        root,
        vec![alice_rename.id()],
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![space_init.id()]),
            name: name("Stale"),
        },
        8,
    );
    let merge_rename = seal_with(
        &base_kernel,
        &alice,
        root,
        vec![alice_rename.id(), bob_rename.id()],
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![alice_rename.id(), bob_rename.id()]),
            name: name("Merged"),
        },
        9,
    );

    // Non-space plain directory rejects RenameSpace.
    let mut plain_kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
    plain_kernel.add_identity(alice.identity()).unwrap();
    plain_kernel
        .create_domain(&alice.caller(&plain_kernel), &genesis)
        .unwrap();
    make_ready_in(&mut plain_kernel, &alice, &manager, domain, vec![]);
    assert_eq!(
        plain_kernel.space_root(&alice.caller(&plain_kernel), domain),
        Ok(None)
    );
    let plain_init = seal_with(
        &plain_kernel,
        &alice,
        root,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
        2,
    );
    let rename_plain = seal_with(
        &plain_kernel,
        &alice,
        root,
        vec![plain_init.id()],
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![plain_init.id()]),
            name: name("Nope"),
        },
        4,
    );
    plain_kernel
        .commit_admission(
            plain_kernel
                .prepare_admission(&alice.caller(&plain_kernel), &plain_init)
                .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        plain_kernel.prepare_admission(&alice.caller(&plain_kernel), &rename_plain),
        Err(RuleError::InvalidDirectoryMetadata)
    ));

    let facts = [
        alice_rename.clone(),
        bob_rename.clone(),
        child_entry.clone(),
    ];
    let mut baseline = None;
    for order in DELIVERY_ORDERS {
        let mut replica = Kernel::new(&mut Entropy(0xf0)).unwrap();
        for actor in [&alice, &bob] {
            replica.add_identity(actor.identity()).unwrap();
        }
        replica
            .create_domain(&alice.caller(&replica), &genesis)
            .unwrap();
        make_ready_in(&mut replica, &alice, &manager, domain, vec![]);
        let id = replica.observe_domain(domain, &bob_record).unwrap();
        replica
            .finish_domain(
                domain,
                id,
                &protocol_types::seal::HistorySealIndex::empty(domain),
            )
            .unwrap();
        make_ready_in(&mut replica, &alice, &manager, domain, vec![]);
        replica.retain_history_candidate(&space_init).unwrap();
        for index in order {
            replica.retain_history_candidate(&facts[index]).unwrap();
        }
        assert_eq!(
            replica.retain_history_candidate(&bad_reuse),
            Err(RuleError::InvalidDirectoryMetadata)
        );
        let caller = alice.caller(&replica);
        assert_eq!(
            replica.space_root(&caller, domain),
            Ok(Some(space.root_ref()))
        );
        let reader = replica.open_read(&caller, domain, root, &[]).unwrap();
        let view = replica.directory_view(&reader).unwrap();
        let header = view.space().unwrap();
        assert_eq!(header.space(), space);
        assert_eq!(header.genesis(), space_init.id());
        assert_eq!(
            header.names(),
            &BTreeMap::from([
                (alice_rename.id(), name("Alpha")),
                (bob_rename.id(), name("Beta")),
            ])
        );
        if let Some(expected) = &baseline {
            assert_eq!(&view, expected);
        } else {
            baseline = Some(view);
        }
        replica.retain_history_candidate(&merge_rename).unwrap();
        let merged = replica.directory_view(&reader).unwrap();
        assert_eq!(
            merged.space().unwrap().names(),
            &BTreeMap::from([(merge_rename.id(), name("Merged"))])
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn directory_entry_preserves_removed_names_for_explicit_recovery() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let init = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
    );
    let created = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![init.id()],
        create(1, "old", TARGET),
    );
    let rename_a = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![created.id()],
        rename(1, vec![created.id()], "alpha"),
    );
    let rename_b = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![created.id()],
        rename(1, vec![created.id()], "beta"),
    );
    let remove_old = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![created.id()],
        remove(1, vec![created.id()]),
    );
    for fact in [&init, &created] {
        admit(&mut kernel, &alice, fact);
    }

    // Concurrent rename + remove converges identically in either order: live rename wins, removed_names stays clean.
    for order in [[&rename_a, &remove_old], [&remove_old, &rename_a]] {
        let (mut replica, _) = setup(&[&alice]);
        for fact in [&init, &created] {
            admit(&mut replica, &alice, fact);
        }
        for fact in order {
            admit(&mut replica, &alice, fact);
        }
        let caller = alice.caller(&replica);
        let reader = replica.open_read(&caller, DOMAIN, DIRECTORY, &[]).unwrap();
        let entry = replica
            .directory_view(&reader)
            .unwrap()
            .entry(entry(1))
            .unwrap()
            .unwrap()
            .clone();
        assert_eq!(
            entry.versions(),
            &BTreeMap::from([(rename_a.id(), name("alpha"))])
        );
        assert!(entry.removed_names().is_empty());
    }

    admit(&mut kernel, &alice, &rename_a);
    admit(&mut kernel, &alice, &rename_b);
    let remove_a = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![rename_a.id()],
        remove(1, vec![rename_a.id()]),
    );
    let remove_b = directory(
        &kernel,
        &alice,
        DIRECTORY,
        vec![rename_b.id()],
        remove(1, vec![rename_b.id()]),
    );
    admit(&mut kernel, &alice, &remove_a);
    admit(&mut kernel, &alice, &remove_b);
    let caller = alice.caller(&kernel);
    let reader = kernel.open_read(&caller, DOMAIN, DIRECTORY, &[]).unwrap();
    let view = kernel.directory_view(&reader).unwrap();
    let deleted = view.entry(entry(1)).unwrap().unwrap();
    assert!(deleted.is_removed());
    assert_eq!(
        deleted.removed_names(),
        &BTreeMap::from([
            (rename_a.id(), name("alpha")),
            (rename_b.id(), name("beta")),
        ])
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn current_seal_index_excludes_retired_unconfirmed_descendants_and_competing_genesis() {
    use replica_kernel::identity::DeviceChanges;

    let alice = Actor::new(10);
    let bob = Actor::new(20);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let add_bob = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &add_bob);
    make_ready(&mut kernel, &alice, &manager, vec![]);

    let sealed_root = file(&kernel, &bob, vec![], 1);
    admit(&mut kernel, &bob, &sealed_root);
    make_ready(&mut kernel, &alice, &manager, vec![sealed_root.id()]);
    // Losing competing genesis arrived unsealed after sealed_root was already confirmed.
    let losing_genesis = file(&kernel, &alice, vec![], 2);
    admit(&mut kernel, &alice, &losing_genesis);

    let unconfirmed_by_bob = file(&kernel, &bob, vec![sealed_root.id()], 3);
    admit(&mut kernel, &bob, &unconfirmed_by_bob);
    let unconfirmed_by_alice_on_bob = file(&kernel, &alice, vec![unconfirmed_by_bob.id()], 4);
    admit(&mut kernel, &alice, &unconfirmed_by_alice_on_bob);
    let active_on_sealed = file(&kernel, &alice, vec![sealed_root.id()], 5);
    admit(&mut kernel, &alice, &active_on_sealed);

    // Retire Bob's device (handing off Bob's user management) before sealing unconfirmed_by_bob.
    let mut entropy = Entropy(0x40);
    let bob_second_device = DeviceSigningKey::generate(&mut entropy).unwrap();
    let bob_second_reg = registration(bob.user, &bob_second_device, 0x41);
    let bob_second_manager =
        ManagementSigningKey::generate(ControlScope::User(bob.user), &mut entropy).unwrap();
    let bob_second_appt = Appointment::new(1, bob_second_reg.subject, &bob_second_manager).unwrap();
    let retire_bob_request = Request {
        scope: ControlScope::User(bob.user),
        predecessor: kernel
            .identity(bob.user)
            .unwrap()
            .current_control()
            .unwrap(),
        term: kernel.identity(bob.user).unwrap().manager().unwrap().term,
        requester: bob.reference(&kernel),
        nonce: IntentNonce::from_bytes([0x42; 32]),
        action: DeviceChanges {
            enroll: vec![bob_second_reg],
            retire: CanonicalSet::new(vec![bob.device.device_id()]),
            next_manager: Some(bob_second_appt),
        },
    };
    let retire_bob = ControlRecord::sign(
        SignedRequest::sign(retire_bob_request, &bob.device).unwrap(),
        bob.reference(&kernel),
        &bob.manager,
    )
    .unwrap();
    kernel.observe_user(&retire_bob).unwrap();

    let caller = alice.caller(&kernel);
    let index = kernel.current_seal_index(&caller, DOMAIN).unwrap();
    assert_eq!(
        index.claims(),
        &BTreeMap::from([(RESOURCE, CanonicalSet::new(vec![active_on_sealed.id()]))])
    );

    // Competing unsealed geneses on a resource fail with AmbiguousResource.
    let (mut comp_kernel, _) = setup(&[&alice]);
    let second_res = ResourceId::from_bytes([0xbb; 32]);
    let policy = comp_kernel
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let source = comp_kernel
        .historical_phase_secret_source(DOMAIN, policy)
        .unwrap()
        .clone();
    let secret = phase_secret(&comp_kernel, &alice);
    let make_comp = |seed| {
        let fact = ResourceFact {
            domain: DOMAIN,
            resource: second_res,
            profile: PROFILE,
            author: alice.reference(&comp_kernel),
            policy,
            parents: CanonicalSet::new(vec![]),
            metadata: ResourceMetadata::Directory(DirectoryChange::Initialize {
                write_policy: ResourceWritePolicy::DomainEditors,
            }),
            write_grant: None,
        };
        OpenedResourceFact::seal(fact, &source, &secret, &alice.device, &mut Entropy(seed)).unwrap()
    };
    let comp_a = make_comp(0x71);
    let comp_b = make_comp(0x72);
    assert_ne!(comp_a.id(), comp_b.id());
    admit(&mut comp_kernel, &alice, &comp_a);
    admit(&mut comp_kernel, &alice, &comp_b);
    assert_eq!(
        comp_kernel.current_seal_index(&alice.caller(&comp_kernel), DOMAIN),
        Err(RuleError::AmbiguousResource)
    );
}
