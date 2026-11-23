use protocol_crypto::{DomainIndexKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::seal::HistorySealIndex;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::files::{
    DirectoryChange, FileVersion, FileVersionProposal, OpenedResourceFact, ResourceFact,
    ResourceMetadata,
};
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

const DIR_MANAGERS: ResourceId = ResourceId::from_bytes([0xb1; 32]);
const DIR_AUTHOR: ResourceId = ResourceId::from_bytes([0xb2; 32]);
const FILE_MANAGERS: ResourceId = ResourceId::from_bytes([0xb4; 32]);
const FILE_AUTHOR: ResourceId = ResourceId::from_bytes([0xb5; 32]);
const FILE_FORGED_META: ResourceId = ResourceId::from_bytes([0xb6; 32]);

fn target(resource: ResourceId) -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource,
    }
}

fn entry(id: u8) -> EntryId {
    EntryId::from_bytes([id; 32])
}

fn name(value: &str) -> EntryName {
    EntryName::new(value).unwrap()
}

fn manager_role() -> Role {
    Role::Manager {
        editors: true,
        viewers: true,
    }
}

fn file_proposal(
    resource: ResourceId,
    parents: Vec<FactId>,
    root: u8,
    write_policy: Option<ResourceWritePolicy>,
) -> FileVersionProposal {
    FileVersionProposal {
        target: target(resource),
        profile: PROFILE,
        parents: CanonicalSet::new(parents),
        version: FileVersion {
            content: content(ObjectId::from_bytes([root; 32]), 0),
            adopted_from: None,
            write_policy,
        },
    }
}

fn commit_file_proposal(
    kernel: &mut Kernel,
    actor: &Actor,
    proposal: &FileVersionProposal,
    seed: u8,
) -> OpenedResourceFact {
    let caller = actor.caller(kernel);
    let plan = kernel.plan_file_version(&caller, proposal).unwrap();
    let secret = phase_secret(kernel, actor);
    let prepared = kernel
        .prepare_file_plan_admission(&caller, &plan, &secret, &actor.device, &mut Entropy(seed))
        .unwrap();
    let fact = prepared.fact().clone();
    assert_eq!(kernel.commit_admission(prepared), Ok(fact.id()));
    fact
}

fn commit_directory_change(
    kernel: &mut Kernel,
    actor: &Actor,
    resource: ResourceId,
    parents: Vec<FactId>,
    change: DirectoryChange,
    seed: u8,
) -> OpenedResourceFact {
    let caller = actor.caller(kernel);
    let secret = phase_secret(kernel, actor);
    let prepared = kernel
        .prepare_directory_admission(
            &caller,
            target(resource),
            PROFILE,
            CanonicalSet::new(parents),
            change,
            &secret,
            &actor.device,
            &mut Entropy(seed),
        )
        .unwrap();
    let fact = prepared.fact().clone();
    assert_eq!(kernel.commit_admission(prepared), Ok(fact.id()));
    fact
}

fn add_space_domain(
    kernel: &mut Kernel,
    owner: &Actor,
    space: SpaceId,
    members: &[(&Actor, Role)],
) {
    let domain = space.default_domain();
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(domain), &mut Entropy(0xe4)).unwrap();
    let genesis = DomainGenesis::sign(
        domain,
        owner.reference(kernel),
        Appointment::new(0, owner.subject(), &manager).unwrap(),
        owner.reference(kernel),
        DomainIndexKey::from_bytes(domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0x40; 32]),
        &owner.device,
    )
    .unwrap();
    kernel
        .create_domain(&owner.caller(kernel), &genesis)
        .unwrap();
    make_ready_in(kernel, owner, &manager, domain, vec![]);
    for (idx, (actor, role)) in members.iter().enumerate() {
        let authority = kernel.authority(domain).unwrap();
        let req = Request {
            scope: ControlScope::Domain(domain),
            predecessor: authority.current_control().unwrap(),
            term: authority.manager().unwrap().term,
            requester: owner.reference(kernel),
            nonce: IntentNonce::from_bytes([0x50 + u8::try_from(idx).unwrap(); 32]),
            action: DomainProposal {
                change: DomainChange::SetMember {
                    user: actor.user,
                    role: Some(*role),
                },
                seal: protocol_types::seal::HistorySeal::empty(domain),
            },
        };
        let rec = ControlRecord::sign(
            SignedRequest::sign(req, &owner.device).unwrap(),
            owner.reference(kernel),
            &manager,
        )
        .unwrap();
        let id = kernel.observe_domain(domain, &rec).unwrap();
        kernel
            .finish_domain(domain, id, &HistorySealIndex::empty(domain))
            .unwrap();
        make_ready_in(kernel, owner, &manager, domain, vec![]);
    }
}

fn commit_space_directory_change(
    kernel: &mut Kernel,
    actor: &Actor,
    space: SpaceId,
    parents: Vec<FactId>,
    change: DirectoryChange,
    seed: u8,
) -> OpenedResourceFact {
    let caller = actor.caller(kernel);
    let domain = space.default_domain();
    let secret = kernel
        .open_current_phase_secret(&caller, domain, &actor.receiving)
        .unwrap();
    let prepared = kernel
        .prepare_directory_admission(
            &caller,
            space.root_ref(),
            PROFILE,
            CanonicalSet::new(parents),
            change,
            &secret,
            &actor.device,
            &mut Entropy(seed),
        )
        .unwrap();
    let fact = prepared.fact().clone();
    assert_eq!(kernel.commit_admission(prepared), Ok(fact.id()));
    fact
}

fn seal_space_directory_fact(
    kernel: &Kernel,
    actor: &Actor,
    space: SpaceId,
    parents: Vec<FactId>,
    change: DirectoryChange,
) -> OpenedResourceFact {
    let domain = space.default_domain();
    let policy = kernel.authority(domain).unwrap().current_control().unwrap();
    let source = kernel
        .historical_phase_secret_source(domain, policy)
        .unwrap();
    let secret = kernel
        .open_current_phase_secret(&actor.caller(kernel), domain, &actor.receiving)
        .unwrap();
    let fact = ResourceFact {
        domain,
        resource: space.root_directory(),
        profile: PROFILE,
        author: actor.reference(kernel),
        policy,
        parents: CanonicalSet::new(parents),
        metadata: ResourceMetadata::Directory(change),
        write_grant: None,
    };
    OpenedResourceFact::seal(fact, source, &secret, &actor.device, &mut Entropy(0x7a)).unwrap()
}

fn set_member(
    kernel: &mut Kernel,
    owner: &Actor,
    manager: &protocol_crypto::ManagementSigningKey,
    user: UserId,
    role: Option<Role>,
    seal_ids: Vec<FactId>,
    nonce: u8,
) {
    let seal = seal_index(kernel, DOMAIN, seal_ids);
    let record = domain_record_with_seal(
        kernel,
        owner,
        owner,
        manager,
        DomainChange::SetMember { user, role },
        &seal,
        nonce,
    );
    apply_sealed_domain(kernel, &record, &seal);
    make_ready(kernel, owner, manager, vec![]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn editors_cannot_create_or_mutate_managers_only_files_or_directories() {
    let owner = Actor::new(10);
    let mgr = Actor::new(20);
    let editor = Actor::new(30);
    let (mut kernel, key) = setup(&[&owner, &mgr, &editor]);

    set_member(
        &mut kernel,
        &owner,
        &key,
        mgr.user,
        Some(manager_role()),
        vec![],
        1,
    );
    set_member(
        &mut kernel,
        &owner,
        &key,
        editor.user,
        Some(Role::Editor),
        vec![],
        2,
    );

    // 1. Ordinary Editor cannot create a ManagersOnly file or directory via planning or forged admission.
    let editor_file_genesis = file_proposal(
        FILE_MANAGERS,
        vec![],
        1,
        Some(ResourceWritePolicy::ManagersOnly),
    );
    assert_eq!(
        kernel
            .plan_file_version(&editor.caller(&kernel), &editor_file_genesis)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    let forged_file_genesis = resource_fact(
        &kernel,
        &editor,
        FILE_MANAGERS,
        vec![],
        ResourceMetadata::File(editor_file_genesis.version.clone()),
    );
    assert_eq!(
        kernel
            .prepare_admission(&editor.caller(&kernel), &forged_file_genesis)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.retain_history_candidate(&forged_file_genesis).err(),
        Some(RuleError::NotAuthorized)
    );

    let editor_dir_change = DirectoryChange::Initialize {
        write_policy: ResourceWritePolicy::ManagersOnly,
    };
    assert_eq!(
        kernel
            .plan_directory_change(
                &editor.caller(&kernel),
                target(DIR_MANAGERS),
                PROFILE,
                CanonicalSet::new(vec![]),
                editor_dir_change.clone(),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    let forged_dir_genesis = resource_fact(
        &kernel,
        &editor,
        DIR_MANAGERS,
        vec![],
        ResourceMetadata::Directory(editor_dir_change),
    );
    assert_eq!(
        kernel
            .prepare_admission(&editor.caller(&kernel), &forged_dir_genesis)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.retain_history_candidate(&forged_dir_genesis).err(),
        Some(RuleError::NotAuthorized)
    );

    // Manager and Owner can create and update ManagersOnly resources.
    let f1 = commit_file_proposal(
        &mut kernel,
        &mgr,
        &file_proposal(
            FILE_MANAGERS,
            vec![],
            10,
            Some(ResourceWritePolicy::ManagersOnly),
        ),
        11,
    );
    let d1 = commit_directory_change(
        &mut kernel,
        &owner,
        DIR_MANAGERS,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::ManagersOnly,
        },
        12,
    );
    let d2 = commit_directory_change(
        &mut kernel,
        &mgr,
        DIR_MANAGERS,
        vec![d1.id()],
        DirectoryChange::Create {
            entry: entry(1),
            name: name("app"),
            target: target(FILE_MANAGERS),
        },
        13,
    );
    let space = SpaceId::from_bytes([0xb3; 32]);
    add_space_domain(
        &mut kernel,
        &owner,
        space,
        &[(&mgr, manager_role()), (&editor, Role::Editor)],
    );
    let sr1 = commit_space_directory_change(
        &mut kernel,
        &mgr,
        space,
        vec![],
        DirectoryChange::InitializeSpace {
            space,
            name: name("LockedSpace"),
            write_policy: ResourceWritePolicy::ManagersOnly,
        },
        14,
    );

    // 2. Editor cannot update a ManagersOnly file or apply Create/Rename/Remove/RenameSpace.
    let editor_file_v2 = file_proposal(FILE_MANAGERS, vec![f1.id()], 15, None);
    assert_eq!(
        kernel
            .plan_file_version(&editor.caller(&kernel), &editor_file_v2)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    let forged_file_v2 = resource_fact(
        &kernel,
        &editor,
        FILE_MANAGERS,
        vec![f1.id()],
        ResourceMetadata::File(editor_file_v2.version),
    );
    assert_eq!(
        kernel
            .prepare_admission(&editor.caller(&kernel), &forged_file_v2)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.retain_history_candidate(&forged_file_v2).err(),
        Some(RuleError::NotAuthorized)
    );

    for (change_kind, target_ref, parent_id, change, is_space) in [
        (
            "create",
            target(DIR_MANAGERS),
            d2.id(),
            DirectoryChange::Create {
                entry: entry(2),
                name: name("rogue"),
                target: target(FILE_MANAGERS),
            },
            false,
        ),
        (
            "rename",
            target(DIR_MANAGERS),
            d2.id(),
            DirectoryChange::Rename {
                entry: entry(1),
                observed: CanonicalSet::new(vec![d2.id()]),
                name: name("hijacked"),
            },
            false,
        ),
        (
            "remove",
            target(DIR_MANAGERS),
            d2.id(),
            DirectoryChange::Remove {
                entry: entry(1),
                observed: CanonicalSet::new(vec![d2.id()]),
            },
            false,
        ),
        (
            "rename_space",
            space.root_ref(),
            sr1.id(),
            DirectoryChange::RenameSpace {
                observed: CanonicalSet::new(vec![sr1.id()]),
                name: name("HijackedSpace"),
            },
            true,
        ),
    ] {
        assert_eq!(
            kernel
                .plan_directory_change(
                    &editor.caller(&kernel),
                    target_ref,
                    PROFILE,
                    CanonicalSet::new(vec![parent_id]),
                    change.clone(),
                )
                .err(),
            Some(RuleError::NotAuthorized),
            "{change_kind}"
        );
        let forged = if is_space {
            seal_space_directory_fact(&kernel, &editor, space, vec![parent_id], change)
        } else {
            resource_fact(
                &kernel,
                &editor,
                target_ref.resource,
                vec![parent_id],
                ResourceMetadata::Directory(change),
            )
        };
        assert_eq!(
            kernel
                .prepare_admission(&editor.caller(&kernel), &forged)
                .err(),
            Some(RuleError::NotAuthorized),
            "{change_kind}"
        );
        assert_eq!(
            kernel.retain_history_candidate(&forged).err(),
            Some(RuleError::NotAuthorized),
            "{change_kind}"
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn author_only_files_and_sticky_directories_isolate_editors_and_preserve_origin() {
    let owner = Actor::new(10);
    let mgr = Actor::new(20);
    let editor_a = Actor::new(30);
    let editor_b = Actor::new(40);
    let (mut kernel, key) = setup(&[&owner, &mgr, &editor_a, &editor_b]);

    set_member(
        &mut kernel,
        &owner,
        &key,
        mgr.user,
        Some(manager_role()),
        vec![],
        1,
    );
    set_member(
        &mut kernel,
        &owner,
        &key,
        editor_a.user,
        Some(Role::Editor),
        vec![],
        2,
    );
    set_member(
        &mut kernel,
        &owner,
        &key,
        editor_b.user,
        Some(Role::Editor),
        vec![],
        3,
    );

    // 3. AuthorOnly file: creator succeeds, other editor fails, manager/owner succeed.
    let f1 = commit_file_proposal(
        &mut kernel,
        &editor_a,
        &file_proposal(
            FILE_AUTHOR,
            vec![],
            1,
            Some(ResourceWritePolicy::AuthorOnly),
        ),
        20,
    );
    let f2 = commit_file_proposal(
        &mut kernel,
        &editor_a,
        &file_proposal(FILE_AUTHOR, vec![f1.id()], 2, None),
        21,
    );
    assert_eq!(
        kernel
            .plan_file_version(
                &editor_b.caller(&kernel),
                &file_proposal(FILE_AUTHOR, vec![f2.id()], 3, None),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    let forged_b = resource_fact(
        &kernel,
        &editor_b,
        FILE_AUTHOR,
        vec![f2.id()],
        ResourceMetadata::File(FileVersion::next(
            content(ObjectId::from_bytes([3; 32]), 0),
            None,
        )),
    );
    assert_eq!(
        kernel
            .prepare_admission(&editor_b.caller(&kernel), &forged_b)
            .err(),
        Some(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.retain_history_candidate(&forged_b).err(),
        Some(RuleError::NotAuthorized)
    );
    let f3 = commit_file_proposal(
        &mut kernel,
        &mgr,
        &file_proposal(FILE_AUTHOR, vec![f2.id()], 4, None),
        22,
    );
    let _f4 = commit_file_proposal(
        &mut kernel,
        &owner,
        &file_proposal(FILE_AUTHOR, vec![f3.id()], 5, None),
        23,
    );

    // 4. AuthorOnly directory (sticky): editors create independently; cannot rename/remove another's entry.
    let d_init = commit_directory_change(
        &mut kernel,
        &editor_a,
        DIR_AUTHOR,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::AuthorOnly,
        },
        30,
    );
    let msg_a = commit_directory_change(
        &mut kernel,
        &editor_a,
        DIR_AUTHOR,
        vec![d_init.id()],
        DirectoryChange::Create {
            entry: entry(10),
            name: name("msg-a"),
            target: target(FILE_AUTHOR),
        },
        31,
    );
    let msg_b = commit_directory_change(
        &mut kernel,
        &editor_b,
        DIR_AUTHOR,
        vec![msg_a.id()],
        DirectoryChange::Create {
            entry: entry(11),
            name: name("msg-b"),
            target: target(FILE_AUTHOR),
        },
        32,
    );

    // Editor B cannot rename or remove Editor A's entry.
    for change in [
        DirectoryChange::Rename {
            entry: entry(10),
            observed: CanonicalSet::new(vec![msg_a.id()]),
            name: name("tampered"),
        },
        DirectoryChange::Remove {
            entry: entry(10),
            observed: CanonicalSet::new(vec![msg_a.id()]),
        },
    ] {
        assert_eq!(
            kernel
                .plan_directory_change(
                    &editor_b.caller(&kernel),
                    target(DIR_AUTHOR),
                    PROFILE,
                    CanonicalSet::new(vec![msg_b.id()]),
                    change.clone(),
                )
                .err(),
            Some(RuleError::NotAuthorized)
        );
        let forged = resource_fact(
            &kernel,
            &editor_b,
            DIR_AUTHOR,
            vec![msg_b.id()],
            ResourceMetadata::Directory(change),
        );
        assert_eq!(
            kernel
                .prepare_admission(&editor_b.caller(&kernel), &forged)
                .err(),
            Some(RuleError::NotAuthorized)
        );
        assert_eq!(
            kernel.retain_history_candidate(&forged).err(),
            Some(RuleError::NotAuthorized)
        );
    }

    // Manager renames msg-a; original creator MUST stay editor_a!
    let msg_a_mgr_renamed = commit_directory_change(
        &mut kernel,
        &mgr,
        DIR_AUTHOR,
        vec![msg_b.id()],
        DirectoryChange::Rename {
            entry: entry(10),
            observed: CanonicalSet::new(vec![msg_a.id()]),
            name: name("msg-a-curated"),
        },
        33,
    );
    // Editor B is still rejected against Manager's rename!
    assert_eq!(
        kernel
            .plan_directory_change(
                &editor_b.caller(&kernel),
                target(DIR_AUTHOR),
                PROFILE,
                CanonicalSet::new(vec![msg_a_mgr_renamed.id()]),
                DirectoryChange::Remove {
                    entry: entry(10),
                    observed: CanonicalSet::new(vec![msg_a_mgr_renamed.id()]),
                },
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    // Editor A (original creator) still succeeds!
    let msg_a_self_renamed = commit_directory_change(
        &mut kernel,
        &editor_a,
        DIR_AUTHOR,
        vec![msg_a_mgr_renamed.id()],
        DirectoryChange::Rename {
            entry: entry(10),
            observed: CanonicalSet::new(vec![msg_a_mgr_renamed.id()]),
            name: name("msg-a-v2"),
        },
        34,
    );
    let _msg_a_removed = commit_directory_change(
        &mut kernel,
        &editor_a,
        DIR_AUTHOR,
        vec![msg_a_self_renamed.id()],
        DirectoryChange::Remove {
            entry: entry(10),
            observed: CanonicalSet::new(vec![msg_a_self_renamed.id()]),
        },
        35,
    );

    // AuthorOnly space root RenameSpace only allowed for creator/Manager/Owner.
    let space = SpaceId::from_bytes([0xb7; 32]);
    add_space_domain(
        &mut kernel,
        &owner,
        space,
        &[
            (&mgr, manager_role()),
            (&editor_a, Role::Editor),
            (&editor_b, Role::Editor),
        ],
    );
    let sr1 = commit_space_directory_change(
        &mut kernel,
        &editor_a,
        space,
        vec![],
        DirectoryChange::InitializeSpace {
            space,
            name: name("PersonalRoom"),
            write_policy: ResourceWritePolicy::AuthorOnly,
        },
        36,
    );
    assert_eq!(
        kernel
            .plan_directory_change(
                &editor_b.caller(&kernel),
                space.root_ref(),
                PROFILE,
                CanonicalSet::new(vec![sr1.id()]),
                DirectoryChange::RenameSpace {
                    observed: CanonicalSet::new(vec![sr1.id()]),
                    name: name("Stolen"),
                },
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    let sr2 = commit_space_directory_change(
        &mut kernel,
        &editor_a,
        space,
        vec![sr1.id()],
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![sr1.id()]),
            name: name("RenamedByCreator"),
        },
        37,
    );
    let _sr3 = commit_space_directory_change(
        &mut kernel,
        &mgr,
        space,
        vec![sr2.id()],
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![sr2.id()]),
            name: name("CuratedByManager"),
        },
        38,
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_rejects_missing_genesis_or_present_non_genesis_write_policy() {
    let owner = Actor::new(10);
    let (mut kernel, _) = setup(&[&owner]);

    // 5a. Genesis file without write_policy -> InvalidResourceMetadata.
    let missing_policy = file_proposal(FILE_FORGED_META, vec![], 1, None);
    assert_eq!(
        kernel
            .plan_file_version(&owner.caller(&kernel), &missing_policy)
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    let forged_genesis = resource_fact(
        &kernel,
        &owner,
        FILE_FORGED_META,
        vec![],
        ResourceMetadata::File(missing_policy.version),
    );
    assert_eq!(
        kernel
            .prepare_admission(&owner.caller(&kernel), &forged_genesis)
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    assert_eq!(
        kernel.retain_history_candidate(&forged_genesis).err(),
        Some(RuleError::InvalidResourceMetadata)
    );

    // Commit valid genesis, then attempt non-genesis with write_policy: Some(...) -> InvalidResourceMetadata.
    let f1 = commit_file_proposal(
        &mut kernel,
        &owner,
        &file_proposal(
            FILE_FORGED_META,
            vec![],
            1,
            Some(ResourceWritePolicy::DomainEditors),
        ),
        10,
    );
    let extra_policy = file_proposal(
        FILE_FORGED_META,
        vec![f1.id()],
        2,
        Some(ResourceWritePolicy::DomainEditors),
    );
    assert_eq!(
        kernel
            .plan_file_version(&owner.caller(&kernel), &extra_policy)
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    let forged_non_genesis = resource_fact(
        &kernel,
        &owner,
        FILE_FORGED_META,
        vec![f1.id()],
        ResourceMetadata::File(extra_policy.version),
    );
    assert_eq!(
        kernel
            .prepare_admission(&owner.caller(&kernel), &forged_non_genesis)
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    assert_eq!(
        kernel.retain_history_candidate(&forged_non_genesis).err(),
        Some(RuleError::InvalidResourceMetadata)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn demoted_manager_loses_managers_only_authority_at_phase_barrier() {
    let owner = Actor::new(10);
    let member = Actor::new(20);
    let (mut kernel, key) = setup(&[&owner, &member]);

    // Phase 1: member is Manager and writes to a ManagersOnly file.
    set_member(
        &mut kernel,
        &owner,
        &key,
        member.user,
        Some(manager_role()),
        vec![],
        1,
    );
    let phase1_control = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let phase1_secret = phase_secret(&kernel, &member);
    let f1 = commit_file_proposal(
        &mut kernel,
        &member,
        &file_proposal(
            FILE_MANAGERS,
            vec![],
            1,
            Some(ResourceWritePolicy::ManagersOnly),
        ),
        10,
    );

    // Owner demotes member -> Editor + RotateSecret (Phase 2). Seal includes f1.
    set_member(
        &mut kernel,
        &owner,
        &key,
        member.user,
        Some(Role::Editor),
        vec![f1.id()],
        2,
    );

    // 6a. Under Phase 2 control, demoted member cannot write to ManagersOnly resource -> NotAuthorized.
    assert_eq!(
        kernel
            .plan_file_version(
                &member.caller(&kernel),
                &file_proposal(FILE_MANAGERS, vec![f1.id()], 2, None),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );

    // 6b. Forged live admission against pre-demotion Phase 1 control -> ClosedPhase.
    let stale_body = ResourceFact {
        domain: DOMAIN,
        resource: FILE_MANAGERS,
        profile: PROFILE,
        author: member.reference(&kernel),
        policy: phase1_control,
        parents: CanonicalSet::new(vec![f1.id()]),
        metadata: ResourceMetadata::File(FileVersion::next(
            content(ObjectId::from_bytes([2; 32]), 0),
            None,
        )),
        write_grant: None,
    };
    let source = kernel
        .historical_phase_secret_source(DOMAIN, phase1_control)
        .unwrap();
    let stale_fact = OpenedResourceFact::seal(
        stale_body,
        source,
        &phase1_secret,
        &member.device,
        &mut Entropy(44),
    )
    .unwrap();
    assert_eq!(
        kernel
            .prepare_admission(&member.caller(&kernel), &stale_fact)
            .err(),
        Some(RuleError::ClosedPhase)
    );

    // Historical fact committed while Manager in Phase 1 remains readable.
    let reader = kernel
        .open_read(&owner.caller(&kernel), DOMAIN, FILE_MANAGERS, &[])
        .unwrap();
    assert_eq!(kernel.file_history(&reader).unwrap().versions(), [f1.id()]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_write_policy_reports_verified_policy_and_enforces_disclosure() {
    let owner = Actor::new(10);
    let mgr = Actor::new(20);
    let late_joiner = Actor::new(30);
    let (mut kernel, key) = setup(&[&owner, &mgr, &late_joiner]);

    set_member(
        &mut kernel,
        &owner,
        &key,
        mgr.user,
        Some(manager_role()),
        vec![],
        1,
    );

    let f1 = commit_file_proposal(
        &mut kernel,
        &mgr,
        &file_proposal(
            FILE_MANAGERS,
            vec![],
            1,
            Some(ResourceWritePolicy::ManagersOnly),
        ),
        10,
    );
    let d1 = commit_directory_change(
        &mut kernel,
        &owner,
        DIR_AUTHOR,
        vec![],
        DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::AuthorOnly,
        },
        11,
    );

    let owner_caller = owner.caller(&kernel);
    let file_reader = kernel
        .open_read(&owner_caller, DOMAIN, FILE_MANAGERS, &[])
        .unwrap();
    let dir_reader = kernel
        .open_read(&owner_caller, DOMAIN, DIR_AUTHOR, &[])
        .unwrap();
    assert_eq!(
        kernel.resource_write_policy(&file_reader),
        Ok(Some((ResourceWritePolicy::ManagersOnly, mgr.user)))
    );
    assert_eq!(
        kernel.resource_write_policy(&dir_reader),
        Ok(Some((ResourceWritePolicy::AuthorOnly, owner.user)))
    );

    // Missing resource returns Ok(None).
    let missing_reader = kernel
        .open_read(
            &owner_caller,
            DOMAIN,
            ResourceId::from_bytes([0xee; 32]),
            &[],
        )
        .unwrap();
    assert_eq!(kernel.resource_write_policy(&missing_reader), Ok(None));

    // Late joiner without historical disclosure gets NotAuthorized on Phase 1 genesis policy.
    set_member(
        &mut kernel,
        &owner,
        &key,
        late_joiner.user,
        Some(Role::Editor),
        vec![f1.id(), d1.id()],
        2,
    );
    let late_caller = late_joiner.caller(&kernel);
    let late_reader = kernel
        .open_read(&late_caller, DOMAIN, FILE_MANAGERS, &[])
        .unwrap();
    assert_eq!(
        kernel.resource_write_policy(&late_reader).err(),
        Some(RuleError::NotAuthorized)
    );
}
