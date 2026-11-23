use protocol_crypto::{DeviceSigner, DeviceSigningKey, ManagementSigningKey, PhaseSecret};
use protocol_types::control::ControlScope;
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::files::{DirectoryChange, OpenedResourceFact, ResourceMetadata};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::*;

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "model/support.rs"]
mod support;
use support::*;

const OTHER: ResourceId = ResourceId::from_bytes([0xb1; 32]);
const DIRECTORY: ResourceId = ResourceId::from_bytes([0xb2; 32]);

fn target(resource: ResourceId) -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource,
    }
}

fn request<'a>(
    fact: &OpenedResourceFact,
    proofs: &'a [(DomainControlId, ResourceSealProof)],
) -> FileReadRequest<'a> {
    FileReadRequest {
        target: target(fact.body().resource),
        version: fact.id(),
        proofs,
    }
}

fn successor(
    previous: &ControlRecord<DomainProposal>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: &HistorySealIndex,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let mut body = previous.request.body.clone();
    body.predecessor = DomainControlId::from_object_id(previous.object_id());
    body.nonce = IntentNonce::from_bytes([nonce; 32]);
    body.action = DomainProposal {
        change,
        seal: seal.commitment(),
    };
    ControlRecord::sign(
        SignedRequest::sign(body, &owner.device).unwrap(),
        previous.host,
        manager,
    )
    .unwrap()
}

fn set_member(
    kernel: &mut Kernel,
    owner: &Actor,
    manager: &ManagementSigningKey,
    member: &Actor,
    role: Option<Role>,
    seal: &HistorySealIndex,
) {
    let record = domain_record_with_seal(
        kernel,
        owner,
        owner,
        manager,
        DomainChange::SetMember {
            user: member.user,
            role,
        },
        seal,
        0x40,
    );
    apply_sealed_domain(kernel, &record, seal);
}

struct Pending {
    owner: Actor,
    newcomer: Actor,
    kernel: Kernel,
    manager: ManagementSigningKey,
    anchor: DomainControlId,
    facts: [OpenedResourceFact; 3],
    records: [ControlRecord<DomainProposal>; 2],
    indexes: [HistorySealIndex; 2],
    proofs: [(DomainControlId, ResourceSealProof); 2],
}

impl Pending {
    fn new() -> Self {
        let owner = Actor::new(10);
        let newcomer = Actor::new(30);
        let (mut kernel, manager) = setup_ready(&[&owner, &newcomer]);
        let anchor = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
        let secret = phase_secret(&kernel, &owner);
        let source = kernel
            .historical_phase_secret_source(DOMAIN, anchor)
            .unwrap()
            .clone();
        let root = file(&kernel, &owner, vec![], 1);
        let other = resource_fact(&kernel, &owner, OTHER, vec![], root.body().metadata.clone());
        kernel.retain_history_candidate(&root).unwrap();
        let first_index = seal_facts(&[&root, &other]);
        let first = domain_record_with_seal(
            &kernel,
            &owner,
            &owner,
            &manager,
            DomainChange::Seal,
            &first_index,
            1,
        );
        let first_id = kernel.observe_domain(DOMAIN, &first).unwrap();
        let mut body = root.body().clone();
        body.policy = first_id;
        body.parents = CanonicalSet::new(vec![root.id()]);
        body.metadata = ResourceMetadata::File(replica_kernel::files::FileVersion {
            content: content(ObjectId::from_bytes([2; 32]), 7),
            adopted_from: None,
            write_policy: None,
        });
        let next =
            OpenedResourceFact::seal(body, &source, &secret, &owner.device, &mut Entropy(0x72))
                .unwrap();
        kernel.retain_history_candidate(&next).unwrap();
        let second_index = seal_facts(&[&next]);
        let second = successor(
            &first,
            &owner,
            &manager,
            DomainChange::SetMember {
                user: newcomer.user,
                role: Some(Role::Viewer),
            },
            &second_index,
            2,
        );
        let second_id = kernel.observe_domain(DOMAIN, &second).unwrap();
        let proofs = [
            (first_id, first_index.prove(RESOURCE)),
            (second_id, second_index.prove(RESOURCE)),
        ];
        Self {
            owner,
            newcomer,
            kernel,
            manager,
            anchor,
            facts: [root, next, other],
            records: [first, second],
            indexes: [first_index, second_index],
            proofs,
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn current_resource_paths_read_pending_policy_facts_without_completing_the_domain() {
    let mut case = Pending::new();
    let caller = case.owner.caller(&case.kernel);
    let checkpoint = case.kernel.control_checkpoint();
    let reader = case
        .kernel
        .open_read(&caller, DOMAIN, RESOURCE, &case.proofs)
        .unwrap();
    let version = case
        .kernel
        .open_file_read(&caller, request(&case.facts[1], &case.proofs))
        .unwrap();
    let expected = [case.facts[0].id(), case.facts[1].id()];
    assert_eq!(
        case.kernel.file_history(&reader).unwrap().versions(),
        expected
    );
    for fact in &case.facts[..2] {
        assert_eq!(case.kernel.read_fact(&reader, fact.id()), Ok(fact));
        assert!(
            !case
                .kernel
                .authority(DOMAIN)
                .unwrap()
                .is_confirmed(fact.id())
        );
    }
    assert_eq!(
        case.kernel.read_file_version(&version),
        Ok(file_version(&case.facts[1]))
    );
    assert_eq!(case.kernel.control_checkpoint(), checkpoint);
    assert_eq!(case.kernel.retained_fact_count(), 2);
    assert!(matches!(
        case.kernel.open_read(&caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        case.kernel
            .open_read(&caller, DOMAIN, RESOURCE, &case.proofs[..1]),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        case.kernel
            .open_read(&caller, DOMAIN, RESOURCE, &case.proofs[1..]),
        Err(RuleError::WaitingSeal)
    ));
    let mut wrong_resource = case.proofs.clone();
    wrong_resource[0].1 = case.indexes[0].prove(OTHER);
    assert!(matches!(
        case.kernel
            .open_read(&caller, DOMAIN, RESOURCE, &wrong_resource),
        Err(RuleError::WrongScope)
    ));
    assert!(matches!(
        case.kernel.open_read(&caller, DOMAIN, OTHER, &case.proofs),
        Err(RuleError::WrongScope)
    ));
    assert!(matches!(
        case.kernel.open_read(
            &case.newcomer.caller(&case.kernel),
            DOMAIN,
            RESOURCE,
            &case.proofs
        ),
        Err(RuleError::NotAuthorized)
    ));
    assert!(matches!(
        case.kernel.open_phase_secret_handle(&caller, DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        case.kernel.open_key_publication(&caller, DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    assert_eq!(
        case.kernel.authority(DOMAIN).unwrap().current_control(),
        Err(RuleError::WaitingSeal)
    );
    assert_eq!(
        case.kernel
            .authority(DOMAIN)
            .unwrap()
            .can_edit(case.owner.user),
        Err(RuleError::WaitingSeal)
    );
    assert_eq!(
        case.kernel
            .finish_domain(DOMAIN, case.proofs[0].0, &case.indexes[0]),
        Err(RuleError::MissingFact(case.facts[2].id()))
    );
    assert_eq!(case.kernel.control_checkpoint(), checkpoint);

    case.kernel
        .retain_history_candidate(&case.facts[2])
        .unwrap();
    for (proof, index) in case.proofs.iter().zip(&case.indexes) {
        case.kernel.finish_domain(DOMAIN, proof.0, index).unwrap();
    }
    assert_eq!(
        case.kernel.read_file_version(&version),
        Err(RuleError::StaleGeneration)
    );
    let settled = case
        .kernel
        .open_read(&caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        case.kernel.file_history(&settled).unwrap().versions(),
        expected
    );
    let settled_version = case
        .kernel
        .open_file_read(&caller, request(&case.facts[1], &[]))
        .unwrap();
    assert_eq!(
        case.kernel.read_file_version(&settled_version),
        Ok(file_version(&case.facts[1]))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn read_eligibility_uses_the_post_tip_phase_and_does_not_share_retained_private_work() {
    let owner = Actor::new(10);
    let member = Actor::new(30);
    let (mut kernel, manager) = setup_ready(&[&owner, &member]);
    let caller = owner.caller(&kernel);
    let local = kernel.open_local_work(&caller).unwrap();
    let root = file(&kernel, &owner, vec![], 1);
    kernel.retain_history_candidate(&root).unwrap();
    let distribution = kernel
        .prepare_key_distribution(
            &caller,
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([0x73; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(0x74),
        )
        .unwrap();
    let index = seal_facts(&[&root]);
    let first = domain_record_with_seal(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(distribution.distribution().clone()),
        },
        &index,
        1,
    );
    let first_id = kernel.observe_domain(DOMAIN, &first).unwrap();
    // This candidate is valid in the immediate predecessor's new phase, but
    // the final membership change closes that phase without sealing it.
    let mut body = root.body().clone();
    body.policy = first_id;
    body.parents = CanonicalSet::new(vec![root.id()]);
    if let ResourceMetadata::File(file) = &mut body.metadata {
        file.write_policy = None;
    }
    let source = kernel
        .historical_fact_evidence(&body.context())
        .unwrap()
        .source()
        .clone();
    let unshared = OpenedResourceFact::seal(
        body,
        &source,
        distribution.secret(),
        &owner.device,
        &mut Entropy(0x75),
    )
    .unwrap();
    kernel.retain_history_candidate(&unshared).unwrap();
    kernel.preserve_work(&local, &unshared).unwrap();
    let second = successor(
        &first,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: member.user,
            role: Some(Role::Viewer),
        },
        &index,
        2,
    );
    let proofs = [
        (first_id, index.prove(RESOURCE)),
        (
            kernel.observe_domain(DOMAIN, &second).unwrap(),
            index.prove(RESOURCE),
        ),
    ];
    let checkpoint = kernel.control_checkpoint();
    let reader = kernel
        .open_read(&caller, DOMAIN, RESOURCE, &proofs)
        .unwrap();
    assert_eq!(kernel.read_fact(&reader, root.id()), Ok(&root));
    assert_eq!(
        kernel.read_fact(&reader, unshared.id()),
        Err(RuleError::ClosedPhase)
    );
    assert!(matches!(
        kernel.open_file_read(&caller, request(&unshared, &proofs)),
        Err(RuleError::ClosedPhase)
    ));
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [root.id()]
    );
    assert_eq!(kernel.work(&local, unshared.id()), Ok(&unshared));
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert!(matches!(
        kernel.open_read(&member.caller(&kernel), DOMAIN, RESOURCE, &proofs),
        Err(RuleError::NotAuthorized)
    ));
}

fn history_grant(
    kernel: &Kernel,
    owner: &Actor,
    member: &Actor,
    policy: DomainControlId,
    secret: &PhaseSecret,
) -> replica_kernel::keys::HistoryKeyGrant {
    let caller = owner.caller(kernel);
    let plan = kernel
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![member.user]),
            IntentNonce::from_bytes([0x61; 32]),
        )
        .unwrap();
    kernel
        .prepare_history_key_grant(&caller, &plan, secret, &mut Entropy(0x62))
        .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_grant_material_and_resource_proofs_cannot_disclose_private_facts_or_hide_removals() {
    let owner = Actor::new(10);
    let member = Actor::new(30);
    let (mut kernel, manager) = setup_ready(&[&owner, &member]);
    let first_policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let first_secret = phase_secret(&kernel, &owner);
    let root = file(&kernel, &owner, vec![], 1);
    let init = resource_fact(
        &kernel,
        &owner,
        DIRECTORY,
        vec![],
        ResourceMetadata::Directory(DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        }),
    );
    let entry_id = EntryId::from_bytes([1; 32]);
    let entry = resource_fact(
        &kernel,
        &owner,
        DIRECTORY,
        vec![init.id()],
        ResourceMetadata::Directory(DirectoryChange::Create {
            entry: entry_id,
            name: EntryName::new("shared before deletion").unwrap(),
            target: target(RESOURCE),
        }),
    );
    for fact in [&root, &init, &entry] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    make_ready(
        &mut kernel,
        &owner,
        &manager,
        vec![root.id(), init.id(), entry.id()],
    );
    let private_policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let private_secret = phase_secret(&kernel, &owner);
    let private = file(&kernel, &owner, vec![root.id()], 2);
    let removal = resource_fact(
        &kernel,
        &owner,
        DIRECTORY,
        vec![entry.id()],
        ResourceMetadata::Directory(DirectoryChange::Remove {
            entry: entry_id,
            observed: CanonicalSet::new(vec![entry.id()]),
        }),
    );
    for fact in [&private, &removal] {
        kernel.retain_history_candidate(fact).unwrap();
    }
    set_member(
        &mut kernel,
        &owner,
        &manager,
        &member,
        Some(Role::Viewer),
        &seal_facts(&[&private, &removal]),
    );
    make_ready(&mut kernel, &owner, &manager, vec![]);
    let shared_grant = history_grant(&kernel, &owner, &member, first_policy, &first_secret);
    let shared = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::GrantHistory {
            grant: Box::new(shared_grant),
        },
        vec![],
        3,
    );
    apply_domain(&mut kernel, &shared);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(member.user),
        Ok(())
    );

    let missing = resource_fact(&kernel, &owner, OTHER, vec![], root.body().metadata.clone());
    let grant = history_grant(&kernel, &owner, &member, private_policy, &private_secret);
    let index = seal_facts(&[&private, &removal, &missing]);
    let record = domain_record_with_seal(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        &index,
        4,
    );
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    let file_proofs = [(control, index.prove(RESOURCE))];
    let directory_proofs = [(control, index.prove(DIRECTORY))];
    let caller = member.caller(&kernel);
    let checkpoint = kernel.control_checkpoint();
    assert!(
        kernel
            .history_material_evidence(&caller, DOMAIN, control)
            .unwrap()
            .decrypt(&member.receiving)
            .unwrap()
            .same_secret(&private_secret)
    );
    let reader = kernel
        .open_read(&caller, DOMAIN, RESOURCE, &file_proofs)
        .unwrap();
    assert_eq!(kernel.read_fact(&reader, root.id()), Ok(&root));
    assert_eq!(
        kernel.read_fact(&reader, private.id()),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(kernel.file_history(&reader), Err(RuleError::NotAuthorized));
    assert!(
        kernel
            .open_file_read(&caller, request(&root, &file_proofs))
            .is_ok()
    );
    assert!(matches!(
        kernel.open_file_read(&caller, request(&private, &file_proofs)),
        Err(RuleError::NotAuthorized)
    ));
    let directory = kernel
        .open_read(&caller, DOMAIN, DIRECTORY, &directory_proofs)
        .unwrap();
    assert_eq!(kernel.read_fact(&directory, init.id()), Ok(&init));
    assert_eq!(kernel.read_fact(&directory, entry.id()), Ok(&entry));
    assert_eq!(
        kernel.read_fact(&directory, removal.id()),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.directory_view(&directory),
        Err(RuleError::NotAuthorized)
    );
    assert!(matches!(
        kernel.open_historical_phase_secret_handle(&caller, DOMAIN, control),
        Err(RuleError::WaitingSeal)
    ));
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    let owner_read = kernel
        .open_read(&owner.caller(&kernel), DOMAIN, DIRECTORY, &directory_proofs)
        .unwrap();
    let expected = kernel.directory_view(&owner_read).unwrap();
    assert!(expected.entry(entry_id).unwrap().unwrap().is_removed());

    kernel.retain_history_candidate(&missing).unwrap();
    kernel.finish_domain(DOMAIN, control, &index).unwrap();
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(kernel.read_fact(&reader, private.id()), Ok(&private));
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [root.id(), private.id()]
    );
    let version = kernel
        .open_file_read(&caller, request(&private, &[]))
        .unwrap();
    assert_eq!(
        kernel.read_file_version(&version),
        Ok(file_version(&private))
    );
    let directory = kernel.open_read(&caller, DOMAIN, DIRECTORY, &[]).unwrap();
    assert_eq!(kernel.directory_view(&directory).unwrap(), expected);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn partial_read_handles_obey_lock_identity_fork_recovery_and_management_barriers() {
    let mut case = Pending::new();
    let caller = case.owner.caller(&case.kernel);
    let read = case
        .kernel
        .open_read(&caller, DOMAIN, RESOURCE, &case.proofs)
        .unwrap();
    let version = case
        .kernel
        .open_file_read(&caller, request(&case.facts[1], &case.proofs))
        .unwrap();
    case.kernel.lock().unwrap();
    assert_eq!(
        case.kernel.read_fact(&read, case.facts[0].id()),
        Err(RuleError::Locked)
    );
    assert_eq!(
        case.kernel.read_file_version(&version),
        Err(RuleError::Locked)
    );
    let caller = case
        .kernel
        .unlock(case.owner.subject(), &case.owner.device)
        .unwrap();
    assert_eq!(
        case.kernel.read_file_version(&version),
        Err(RuleError::StaleGeneration)
    );
    let version = case
        .kernel
        .open_file_read(&caller, request(&case.facts[1], &case.proofs))
        .unwrap();
    let extra = DeviceSigningKey::generate(&mut Entropy(0x83)).unwrap();
    let enrollment = user_record(
        &case.owner,
        case.owner.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(case.owner.user, &extra, 0x84)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        5,
    );
    let enrolled = case.kernel.observe_user(&enrollment).unwrap();
    assert_eq!(
        case.kernel.read_file_version(&version),
        Err(RuleError::StaleGeneration)
    );
    let version = case
        .kernel
        .open_file_read(&caller, request(&case.facts[1], &case.proofs))
        .unwrap();
    let sibling = successor(
        &case.records[0],
        &case.owner,
        &case.manager,
        DomainChange::SetMember {
            user: case.newcomer.user,
            role: Some(Role::Editor),
        },
        &case.indexes[1],
        6,
    );
    case.kernel.observe_domain(DOMAIN, &sibling).unwrap();
    assert_eq!(
        case.kernel.read_file_version(&version),
        Err(RuleError::StaleGeneration)
    );
    assert!(matches!(
        case.kernel
            .open_read(&caller, DOMAIN, RESOURCE, &case.proofs),
        Err(RuleError::ControlFork)
    ));
    assert!(
        case.kernel
            .validate_resource_seal_chain(DOMAIN, RESOURCE, &case.proofs)
            .is_ok()
    );
    let fresh =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x90)).unwrap();
    let restore = recovery(&case.kernel, &case.owner, case.anchor, &fresh, 7);
    case.kernel.recover_domain(&restore).unwrap();
    assert!(matches!(
        case.kernel
            .open_read(&caller, DOMAIN, RESOURCE, &case.proofs),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        case.kernel
            .validate_resource_seal_chain(DOMAIN, RESOURCE, &case.proofs),
        Err(RuleError::ClosedPhase)
    ));
    let reader = case
        .kernel
        .open_read(&caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        case.kernel.read_fact(&reader, case.facts[0].id()),
        Err(RuleError::ClosedPhase)
    );
    assert_eq!(case.kernel.retained_fact_count(), 2);
    assert!(
        !case
            .kernel
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(case.facts[0].id())
    );

    let replacement_subject = Subject {
        user: case.owner.user,
        device: extra.device_id(),
    };
    let user_manager =
        ManagementSigningKey::generate(ControlScope::User(case.owner.user), &mut Entropy(0x91))
            .unwrap();
    let retire = user_record(
        &case.owner,
        enrolled,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![case.owner.device.device_id()]),
            next_manager: Some(Appointment::new(1, replacement_subject, &user_manager).unwrap()),
        },
        8,
    );
    case.kernel.observe_user(&retire).unwrap();
    let replacement = case
        .kernel
        .authenticate(replacement_subject, &extra)
        .unwrap();
    assert!(matches!(
        case.kernel.open_read(&replacement, DOMAIN, RESOURCE, &[]),
        Err(RuleError::ManagementHostUnavailable)
    ));
    assert_eq!(
        case.kernel.read_fact(&reader, case.facts[0].id()),
        Err(RuleError::StaleGeneration)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_paths_cannot_admit_a_removed_and_readded_member() {
    let owner = Actor::new(10);
    let member = Actor::new(30);
    let (mut kernel, manager) = setup_ready(&[&owner, &member]);
    set_member(
        &mut kernel,
        &owner,
        &manager,
        &member,
        Some(Role::Viewer),
        &HistorySealIndex::empty(DOMAIN),
    );
    make_ready(&mut kernel, &owner, &manager, vec![]);
    let root = file(&kernel, &owner, vec![], 1);
    let missing = resource_fact(&kernel, &owner, OTHER, vec![], root.body().metadata.clone());
    kernel.retain_history_candidate(&root).unwrap();
    let first_index = seal_facts(&[&root, &missing]);
    let second_index = seal_facts(&[&root]);
    let remove = domain_record_with_seal(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: member.user,
            role: None,
        },
        &first_index,
        1,
    );
    let readd = successor(
        &remove,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: member.user,
            role: Some(Role::Viewer),
        },
        &second_index,
        2,
    );
    let proofs = [
        (
            kernel.observe_domain(DOMAIN, &remove).unwrap(),
            first_index.prove(RESOURCE),
        ),
        (
            kernel.observe_domain(DOMAIN, &readd).unwrap(),
            second_index.prove(RESOURCE),
        ),
    ];
    let caller = member.caller(&kernel);
    let checkpoint = kernel.control_checkpoint();
    assert!(
        kernel
            .validate_resource_seal_chain(DOMAIN, RESOURCE, &proofs)
            .is_ok()
    );
    assert!(matches!(
        kernel.open_read(&caller, DOMAIN, RESOURCE, &proofs),
        Err(RuleError::NotAuthorized)
    ));
    assert!(matches!(
        kernel.open_file_read(&caller, request(&root, &proofs)),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    kernel.retain_history_candidate(&missing).unwrap();
    kernel
        .finish_domain(DOMAIN, proofs[0].0, &first_index)
        .unwrap();
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(member.user),
        Err(RuleError::NotAuthorized)
    );
    kernel
        .finish_domain(DOMAIN, proofs[1].0, &second_index)
        .unwrap();
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(kernel.read_fact(&reader, root.id()), Ok(&root));
}
