use protocol_crypto::{DeviceSigner, DeviceSigningKey, DomainIndexKey, ManagementSigningKey};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::files::{
    LogBodyRef, LogFact, LogSegment, OpenedResourceFact, ResourceFact, ResourceMetadata,
    SignedResourceFact,
};
use replica_kernel::*;

use crate::support::*;

const LOG_RES: ResourceId = ResourceId::from_bytes([0xe1; 32]);
const LOG_RES_2: ResourceId = ResourceId::from_bytes([0xe2; 32]);
const LOG_RES_3: ResourceId = ResourceId::from_bytes([0xe3; 32]);
const LOG_RES_4: ResourceId = ResourceId::from_bytes([0xe4; 32]);
const FILE_RES: ResourceId = ResourceId::from_bytes([0xe5; 32]);
const GROUP_ALPHA: GroupId = GroupId::from_bytes([0x91; 32]);
const WRITE_GRANT_ID: InvitationId = InvitationId::from_bytes([0x92; 32]);

fn target(resource: ResourceId) -> ResourceRef {
    ResourceRef {
        domain: DOMAIN,
        resource,
    }
}

fn segment(epoch: u32, event_count: u32, seed: u8, payload: &[u8]) -> LogSegment {
    LogSegment {
        storage_epoch: StorageEpoch::new(epoch),
        event_count,
        event_root: LogEventRoot::from_bytes([seed; 32]),
        compression: PayloadCompressionV1::None,
        body: LogBodyRef::Inline(payload.to_vec()),
    }
}

fn add_members_and_ready(
    kernel: &mut Kernel,
    owner: &Actor,
    manager: &ManagementSigningKey,
    members: &[(&Actor, Role)],
) {
    let mut nonce = 0x30_u8;
    for &(actor, role) in members {
        let rec = domain_record(
            kernel,
            owner,
            owner,
            manager,
            DomainChange::SetMember {
                user: actor.user,
                role: Some(role),
            },
            vec![],
            nonce,
        );
        nonce = nonce.wrapping_add(1);
        apply_domain(kernel, &rec);
    }
    make_ready(kernel, owner, manager, vec![]);
}

fn clone_ready_replica(actors: &[&Actor], history: &[ControlRecord<DomainProposal>]) -> Kernel {
    let mut entropy = Entropy(0xf0);
    let mut kernel = Kernel::new(&mut entropy).unwrap();
    for actor in actors {
        kernel.add_identity(actor.identity()).unwrap();
    }
    let owner = actors[0];
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0)).unwrap();
    let genesis = DomainGenesis::sign(
        DOMAIN,
        owner.reference(&kernel),
        Appointment::new(0, owner.subject(), &manager).unwrap(),
        owner.reference(&kernel),
        DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    kernel
        .create_domain(&owner.caller(&kernel), &genesis)
        .unwrap();
    for record in history {
        apply_domain(&mut kernel, record);
    }
    kernel
}

fn setup_logged_domain(
    actors: &[&Actor],
    roles: &[(&Actor, Role)],
) -> (
    Kernel,
    ManagementSigningKey,
    Vec<ControlRecord<DomainProposal>>,
) {
    let (mut kernel, manager) = setup(actors);
    let mut applied = Vec::new();
    let mut nonce = 0x30_u8;
    for &(actor, role) in roles {
        let rec = domain_record(
            &kernel,
            actors[0],
            actors[0],
            &manager,
            DomainChange::SetMember {
                user: actor.user,
                role: Some(role),
            },
            vec![],
            nonce,
        );
        nonce = nonce.wrapping_add(1);
        apply_domain(&mut kernel, &rec);
        applied.push(rec);
    }
    let seal = seal_index(&kernel, DOMAIN, vec![]);
    let authority = kernel.authority(DOMAIN).unwrap();
    let seed = authority.current_phase().unwrap().to_le_bytes()[0];
    let prepared = kernel
        .prepare_key_distribution(
            &actors[0].caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap();
    let rec = domain_record_with_seal(
        &kernel,
        actors[0],
        actors[0],
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        &seal,
        seed,
    );
    apply_sealed_domain(&mut kernel, &rec, &seal);
    applied.push(rec);
    (kernel, manager, applied)
}

fn commit_log_init(
    kernel: &mut Kernel,
    actor: &Actor,
    resource: ResourceId,
    write_policy: ResourceWritePolicy,
    seed: u8,
) -> OpenedResourceFact {
    let caller = actor.caller(kernel);
    let plan = kernel
        .plan_log_initialize(&caller, target(resource), PROFILE, write_policy)
        .unwrap();
    let secret = phase_secret(kernel, actor);
    let prepared = kernel
        .prepare_log_plan_admission(&caller, &plan, &secret, &actor.device, &mut Entropy(seed))
        .unwrap();
    let fact = prepared.fact().clone();
    kernel.replay_log_preparation(&fact).unwrap();
    assert_eq!(kernel.commit_admission(prepared), Ok(fact.id()));
    fact
}

fn commit_log_segment(
    kernel: &mut Kernel,
    actor: &Actor,
    resource: ResourceId,
    parents: Vec<FactId>,
    seg: LogSegment,
    seed: u8,
) -> OpenedResourceFact {
    let caller = actor.caller(kernel);
    let plan = kernel
        .plan_log_append(
            &caller,
            target(resource),
            PROFILE,
            CanonicalSet::new(parents),
            seg,
        )
        .unwrap();
    kernel
        .check_log_fact_context(&caller, &plan.fact().context())
        .unwrap();
    let secret = phase_secret(kernel, actor);
    let prepared = kernel
        .prepare_log_plan_admission(&caller, &plan, &secret, &actor.device, &mut Entropy(seed))
        .unwrap();
    let fact = prepared.fact().clone();
    kernel.replay_log_preparation(&fact).unwrap();
    assert_eq!(kernel.commit_admission(prepared), Ok(fact.id()));
    fact
}

fn wire_roundtrip_and_retain(
    replica: &mut Kernel,
    reader: &Actor,
    original: &SignedResourceFact,
) -> FactId {
    let bytes = original.to_canonical_bytes();
    let decoded = SignedResourceFact::from_canonical_bytes(&bytes).unwrap();
    let opened = open_fact(replica, reader, decoded).unwrap();
    replica.retain_history_candidate(&opened).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_concurrent_authored_segments_converge_across_replicas() {
    let owner = Actor::new(10);
    let alice = Actor::new(20);
    let bob = Actor::new(30);
    let (mut kernel, _manager, history) = setup_logged_domain(
        &[&owner, &alice, &bob],
        &[(&alice, Role::Editor), (&bob, Role::Editor)],
    );
    let mut replica_a = clone_ready_replica(&[&owner, &alice, &bob], &history);
    let mut replica_b = clone_ready_replica(&[&owner, &alice, &bob], &history);

    let genesis = commit_log_init(
        &mut kernel,
        &owner,
        LOG_RES,
        ResourceWritePolicy::DomainEditors,
        0x10,
    );

    let alice_seg1 = commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES,
        vec![genesis.id()],
        segment(20_000, 1, 0x11, b"alice-msg-1"),
        0x11,
    );
    let alice_seg2 = commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES,
        vec![alice_seg1.id()],
        LogSegment {
            storage_epoch: StorageEpoch::new(20_000),
            event_count: 3,
            event_root: LogEventRoot::from_bytes([0x12; 32]),
            compression: PayloadCompressionV1::Zstd,
            body: LogBodyRef::External(content(ObjectId::from_bytes([0x71; 32]), 4096)),
        },
        0x12,
    );

    let bob_seg1 = commit_log_segment(
        &mut kernel,
        &bob,
        LOG_RES,
        vec![genesis.id()],
        segment(20_000, 1, 0x21, b"bob-msg-1"),
        0x21,
    );
    // Bob replies referencing Alice's seg1 while still anchored to Bob's own chain.
    let bob_seg2 = commit_log_segment(
        &mut kernel,
        &bob,
        LOG_RES,
        vec![bob_seg1.id(), alice_seg1.id()],
        segment(20_001, 2, 0x22, b"bob-reply-alice"),
        0x22,
    );

    for fact in [&genesis, &alice_seg1, &alice_seg2, &bob_seg1, &bob_seg2] {
        wire_roundtrip_and_retain(&mut replica_a, &alice, fact.original());
    }
    for fact in [&genesis, &bob_seg1, &alice_seg1, &bob_seg2, &alice_seg2] {
        wire_roundtrip_and_retain(&mut replica_b, &bob, fact.original());
    }

    let owner_handle = kernel
        .open_read(&owner.caller(&kernel), DOMAIN, LOG_RES, &[])
        .unwrap();
    let a_handle = replica_a
        .open_read(&alice.caller(&replica_a), DOMAIN, LOG_RES, &[])
        .unwrap();
    let b_handle = replica_b
        .open_read(&bob.caller(&replica_b), DOMAIN, LOG_RES, &[])
        .unwrap();

    let owner_hist = kernel.log_history(&owner_handle).unwrap();
    let a_hist = replica_a.log_history(&a_handle).unwrap();
    let b_hist = replica_b.log_history(&b_handle).unwrap();
    assert_eq!(owner_hist, a_hist);
    assert_eq!(owner_hist, b_hist);
    assert_eq!(owner_hist.genesis(), Some(genesis.id()));
    assert_eq!(owner_hist.facts().len(), 5);
    assert_eq!(owner_hist.segments().len(), 4);

    assert_eq!(
        replica_a
            .log_author_tips(&a_handle, alice.subject())
            .unwrap(),
        CanonicalSet::new(vec![alice_seg2.id()])
    );
    assert_eq!(
        replica_b.log_author_tips(&b_handle, bob.subject()).unwrap(),
        CanonicalSet::new(vec![bob_seg2.id()])
    );
    assert_eq!(
        replica_a
            .log_author_tips(&a_handle, owner.subject())
            .unwrap(),
        CanonicalSet::new(vec![genesis.id()])
    );
    assert_eq!(
        replica_a.read_log_fact(&a_handle, bob_seg2.id()).unwrap(),
        &LogFact::AppendSegment(segment(20_001, 2, 0x22, b"bob-reply-alice"))
    );

    let missing_handle = replica_a
        .open_read(&alice.caller(&replica_a), DOMAIN, LOG_RES_2, &[])
        .unwrap();
    assert!(
        replica_a
            .log_author_tips(&missing_handle, alice.subject())
            .unwrap()
            .as_slice()
            .is_empty()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_enforces_write_policies_groups_and_delegated_write_grants() {
    let owner = Actor::new(10);
    let alice = Actor::new(20);
    let bob = Actor::new(30);
    let charlie = Actor::new(40);
    let (mut kernel, manager) = setup(&[&owner, &alice, &bob, &charlie]);
    add_members_and_ready(
        &mut kernel,
        &owner,
        &manager,
        &[
            (&alice, Role::Editor),
            (&bob, Role::Editor),
            (&charlie, Role::Viewer),
        ],
    );

    // 1. ManagersOnly
    assert_eq!(
        kernel
            .plan_log_initialize(
                &alice.caller(&kernel),
                target(LOG_RES),
                PROFILE,
                ResourceWritePolicy::ManagersOnly,
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    let mgr_gen = commit_log_init(
        &mut kernel,
        &owner,
        LOG_RES,
        ResourceWritePolicy::ManagersOnly,
        0x10,
    );
    assert_eq!(
        kernel
            .plan_log_append(
                &alice.caller(&kernel),
                target(LOG_RES),
                PROFILE,
                CanonicalSet::new(vec![mgr_gen.id()]),
                segment(1, 1, 1, b"nope"),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    commit_log_segment(
        &mut kernel,
        &owner,
        LOG_RES,
        vec![mgr_gen.id()],
        segment(1, 1, 2, b"owner-ok"),
        0x11,
    );

    // 2. AuthorOnly
    let auth_gen = commit_log_init(
        &mut kernel,
        &alice,
        LOG_RES_2,
        ResourceWritePolicy::AuthorOnly,
        0x12,
    );
    assert_eq!(
        kernel
            .plan_log_append(
                &bob.caller(&kernel),
                target(LOG_RES_2),
                PROFILE,
                CanonicalSet::new(vec![auth_gen.id()]),
                segment(1, 1, 3, b"bob-blocked"),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES_2,
        vec![auth_gen.id()],
        segment(1, 1, 4, b"alice-ok"),
        0x13,
    );

    // 3. Group(GroupId) scoped write barrier without global phase rotation
    let group_gen = commit_log_init(
        &mut kernel,
        &owner,
        LOG_RES_3,
        ResourceWritePolicy::Group(GROUP_ALPHA),
        0x14,
    );
    let initial_phase = kernel.authority(DOMAIN).unwrap().current_phase().unwrap();
    assert_eq!(
        kernel
            .plan_log_append(
                &bob.caller(&kernel),
                target(LOG_RES_3),
                PROFILE,
                CanonicalSet::new(vec![group_gen.id()]),
                segment(1, 1, 5, b"not-in-group"),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    for (member, nonce) in [(&alice, 0x50_u8), (&bob, 0x51_u8)] {
        let rec = domain_record(
            &kernel,
            &owner,
            &owner,
            &manager,
            DomainChange::SetGroupMember {
                group: GROUP_ALPHA,
                user: member.user,
                active: true,
            },
            vec![],
            nonce,
        );
        apply_domain(&mut kernel, &rec);
    }
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().current_phase().unwrap(),
        initial_phase
    );
    let bob_g1 = commit_log_segment(
        &mut kernel,
        &bob,
        LOG_RES_3,
        vec![group_gen.id()],
        segment(1, 1, 6, b"bob-in-group"),
        0x15,
    );
    let remove_bob_group = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetGroupMember {
            group: GROUP_ALPHA,
            user: bob.user,
            active: false,
        },
        vec![],
        0x52,
    );
    apply_domain(&mut kernel, &remove_bob_group);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().current_phase().unwrap(),
        initial_phase
    );
    assert_eq!(
        kernel
            .plan_log_append(
                &bob.caller(&kernel),
                target(LOG_RES_3),
                PROFILE,
                CanonicalSet::new(vec![bob_g1.id()]),
                segment(1, 1, 7, b"bob-removed-from-group"),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
    commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES_3,
        vec![group_gen.id()],
        segment(1, 1, 8, b"alice-still-active"),
        0x16,
    );

    // 4. Delegated WriteResource grant + RevokeWriteGrant
    let dom_gen_id = kernel
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .genesis;
    let ticket_key = DeviceSigningKey::generate(&mut Entropy(0x77)).unwrap();
    let grant = SignedGrantV1::sign_write_resource(
        WRITE_GRANT_ID,
        PROFILE,
        owner.reference(&kernel),
        *ticket_key.device_id().as_bytes(),
        None,
        DOMAIN,
        dom_gen_id,
        LOG_RES_3,
        charlie.user,
        &owner.device,
    )
    .unwrap();
    let c_caller = charlie.caller(&kernel);
    let plan = kernel
        .plan_log_append_with_grant(
            &c_caller,
            target(LOG_RES_3),
            PROFILE,
            CanonicalSet::new(vec![group_gen.id()]),
            segment(1, 1, 9, b"charlie-delegated"),
            Some(Box::new(grant.clone())),
        )
        .unwrap();
    kernel
        .check_log_fact_context_with_grant(&c_caller, &plan.fact().context(), Some(&grant))
        .unwrap();
    let c_secret = phase_secret(&kernel, &charlie);
    let c_prepared = kernel
        .prepare_log_plan_admission(
            &c_caller,
            &plan,
            &c_secret,
            &charlie.device,
            &mut Entropy(0x17),
        )
        .unwrap();
    let charlie_seg = c_prepared.fact().clone();
    kernel.commit_admission(c_prepared).unwrap();

    let revoke_grant = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::RevokeWriteGrant {
            grant: WRITE_GRANT_ID,
        },
        vec![],
        0x53,
    );
    apply_domain(&mut kernel, &revoke_grant);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().current_phase().unwrap(),
        initial_phase
    );
    assert_eq!(
        kernel
            .plan_log_append_with_grant(
                &charlie.caller(&kernel),
                target(LOG_RES_3),
                PROFILE,
                CanonicalSet::new(vec![charlie_seg.id()]),
                segment(1, 1, 10, b"charlie-revoked"),
                Some(Box::new(grant)),
            )
            .err(),
        Some(RuleError::NotAuthorized)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_revocation_seal_preserves_sealed_segments_and_blocks_unsealed_old_phase() {
    let owner = Actor::new(10);
    let bob = Actor::new(20);
    let (mut kernel, manager) = setup(&[&owner, &bob]);
    add_members_and_ready(&mut kernel, &owner, &manager, &[(&bob, Role::Editor)]);

    let genesis = commit_log_init(
        &mut kernel,
        &owner,
        LOG_RES,
        ResourceWritePolicy::DomainEditors,
        0x10,
    );
    let bob_sealed = commit_log_segment(
        &mut kernel,
        &bob,
        LOG_RES,
        vec![genesis.id()],
        segment(100, 1, 0x11, b"bob-before-seal"),
        0x11,
    );

    // Prepare Bob's offline segment under old phase without committing to shared kernel yet.
    let bob_unsealed_plan = kernel
        .plan_log_append(
            &bob.caller(&kernel),
            target(LOG_RES),
            PROFILE,
            CanonicalSet::new(vec![bob_sealed.id()]),
            segment(1, 1, 0x12, b"bob-backdated-unsealed"),
        )
        .unwrap();
    let bob_old_secret = phase_secret(&kernel, &bob);
    let bob_unsealed = kernel
        .prepare_log_plan_admission(
            &bob.caller(&kernel),
            &bob_unsealed_plan,
            &bob_old_secret,
            &bob.device,
            &mut Entropy(0x12),
        )
        .unwrap()
        .fact()
        .clone();

    let seal = seal_facts(&[&genesis, &bob_sealed]);
    let remove_bob = domain_record_with_seal(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        &seal,
        0x60,
    );
    apply_sealed_domain(&mut kernel, &remove_bob, &seal);
    make_ready(
        &mut kernel,
        &owner,
        &manager,
        vec![genesis.id(), bob_sealed.id()],
    );

    let owner_handle = kernel
        .open_read(&owner.caller(&kernel), DOMAIN, LOG_RES, &[])
        .unwrap();
    let hist = kernel.log_history(&owner_handle).unwrap();
    assert_eq!(hist.facts(), &[genesis.id(), bob_sealed.id()]);

    // Even if retained as candidate history, unsealed old-phase segment stays out of shared history
    // and cannot backfill regardless of its storage_epoch.
    kernel.retain_history_candidate(&bob_unsealed).unwrap();
    assert_eq!(
        kernel.read_fact(&owner_handle, bob_unsealed.id()).err(),
        Some(RuleError::ClosedPhase)
    );
    assert_eq!(
        kernel.log_history(&owner_handle).unwrap().facts(),
        &[genesis.id(), bob_sealed.id()]
    );
    assert_eq!(
        kernel.replay_admission(&bob_unsealed).err(),
        Some(RuleError::NotAuthorized)
    );

    let bob_local = kernel.open_local_work(&bob.caller(&kernel)).unwrap();
    let work_id = kernel.preserve_work(&bob_local, &bob_unsealed).unwrap();
    assert_eq!(
        kernel.work_disposition(&bob_local, work_id).unwrap(),
        WorkDisposition::LocalOnly
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_preserves_same_device_forks_and_accepts_late_storage_epoch() {
    let owner = Actor::new(10);
    let alice = Actor::new(20);
    let (mut kernel, _manager, history) =
        setup_logged_domain(&[&owner, &alice], &[(&alice, Role::Editor)]);
    let mut fork_branch = clone_ready_replica(&[&owner, &alice], &history);

    let genesis = commit_log_init(
        &mut kernel,
        &owner,
        LOG_RES,
        ResourceWritePolicy::DomainEditors,
        0x10,
    );
    wire_roundtrip_and_retain(&mut fork_branch, &alice, genesis.original());

    let seg_base = commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES,
        vec![genesis.id()],
        segment(100, 1, 0x11, b"base"),
        0x11,
    );
    wire_roundtrip_and_retain(&mut fork_branch, &alice, seg_base.original());

    let fork_a = commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES,
        vec![seg_base.id()],
        segment(100, 1, 0x12, b"fork-a"),
        0x12,
    );
    let fork_b = commit_log_segment(
        &mut fork_branch,
        &alice,
        LOG_RES,
        vec![seg_base.id()],
        segment(100, 1, 0x13, b"fork-b"),
        0x13,
    );
    assert_ne!(fork_a.id(), fork_b.id());

    kernel.retain_history_candidate(&fork_b).unwrap();
    let handle = kernel
        .open_read(&alice.caller(&kernel), DOMAIN, LOG_RES, &[])
        .unwrap();
    let tips = kernel.log_author_tips(&handle, alice.subject()).unwrap();
    assert_eq!(tips, CanonicalSet::new(vec![fork_a.id(), fork_b.id()]));

    // Valid late-arrival older storage_epoch in the same active policy phase merges both fork heads.
    let merge = commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES,
        vec![fork_a.id(), fork_b.id()],
        segment(10, 1, 0x14, b"late-epoch-merge"),
        0x14,
    );
    let merged_tips = kernel.log_author_tips(&handle, alice.subject()).unwrap();
    assert_eq!(merged_tips, CanonicalSet::new(vec![merge.id()]));
    assert_eq!(kernel.log_history(&handle).unwrap().segments().len(), 4);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_rejects_adversarial_boundaries_and_cross_kind_confusion() {
    let owner = Actor::new(10);
    let alice = Actor::new(20);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&owner, &alice, &bob]);
    add_members_and_ready(
        &mut kernel,
        &owner,
        &manager,
        &[(&alice, Role::Editor), (&bob, Role::Editor)],
    );

    let genesis = commit_log_init(
        &mut kernel,
        &owner,
        LOG_RES,
        ResourceWritePolicy::DomainEditors,
        0x10,
    );
    let alice_seg = commit_log_segment(
        &mut kernel,
        &alice,
        LOG_RES,
        vec![genesis.id()],
        segment(1, 1, 0x11, b"alice-1"),
        0x11,
    );

    let policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    fn seal_raw_log(
        kernel: &Kernel,
        actor: &Actor,
        resource: ResourceId,
        parents: Vec<FactId>,
        log_fact: LogFact,
        policy: DomainControlId,
    ) -> OpenedResourceFact {
        seal_fact(
            kernel,
            actor,
            ResourceFact {
                domain: DOMAIN,
                resource,
                profile: PROFILE,
                author: actor.reference(kernel),
                policy,
                parents: CanonicalSet::new(parents),
                metadata: ResourceMetadata::AppendLog(log_fact),
                write_grant: None,
            },
            &actor.device,
        )
    }

    // 1. event_count == 0
    let zero_ev = segment(1, 0, 1, b"bad");
    assert_eq!(
        kernel
            .plan_log_append(
                &alice.caller(&kernel),
                target(LOG_RES),
                PROFILE,
                CanonicalSet::new(vec![alice_seg.id()]),
                zero_ev.clone(),
            )
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    let raw_zero = seal_raw_log(
        &kernel,
        &alice,
        LOG_RES,
        vec![alice_seg.id()],
        LogFact::AppendSegment(zero_ev),
        policy,
    );
    assert_eq!(
        kernel.retain_history_candidate(&raw_zero).err(),
        Some(RuleError::InvalidResourceMetadata)
    );

    // 2. Empty and oversized inline payload, plus out-of-range external payload lengths
    for bad_inline in [vec![], vec![0_u8; MAX_INLINE_LOG_SEGMENT_BYTES + 1]] {
        let seg = LogSegment {
            storage_epoch: StorageEpoch::new(1),
            event_count: 1,
            event_root: LogEventRoot::from_bytes([0x22; 32]),
            compression: PayloadCompressionV1::None,
            body: LogBodyRef::Inline(bad_inline),
        };
        assert_eq!(
            kernel
                .plan_log_append(
                    &alice.caller(&kernel),
                    target(LOG_RES),
                    PROFILE,
                    CanonicalSet::new(vec![alice_seg.id()]),
                    seg.clone(),
                )
                .err(),
            Some(RuleError::InvalidResourceMetadata)
        );
        let raw = seal_raw_log(
            &kernel,
            &alice,
            LOG_RES,
            vec![alice_seg.id()],
            LogFact::AppendSegment(seg),
            policy,
        );
        assert_eq!(
            kernel.retain_history_candidate(&raw).err(),
            Some(RuleError::InvalidResourceMetadata)
        );
    }
    for bad_ext_len in [0_u64, (MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES as u64) + 1] {
        let bad_ext = LogSegment {
            storage_epoch: StorageEpoch::new(1),
            event_count: 1,
            event_root: LogEventRoot::from_bytes([0x29; 32]),
            compression: PayloadCompressionV1::Zstd,
            body: LogBodyRef::External(content(ObjectId::from_bytes([0x61; 32]), bad_ext_len)),
        };
        assert_eq!(
            kernel
                .plan_log_append(
                    &alice.caller(&kernel),
                    target(LOG_RES),
                    PROFILE,
                    CanonicalSet::new(vec![alice_seg.id()]),
                    bad_ext.clone(),
                )
                .err(),
            Some(RuleError::InvalidResourceMetadata)
        );
        let raw_bad_ext = seal_raw_log(
            &kernel,
            &alice,
            LOG_RES,
            vec![alice_seg.id()],
            LogFact::AppendSegment(bad_ext),
            policy,
        );
        assert_eq!(
            kernel.retain_history_candidate(&raw_bad_ext).err(),
            Some(RuleError::InvalidResourceMetadata)
        );
    }

    // 3. Cross-domain external ContentRef
    let other_domain = AccessDomainId::from_bytes([0xee; 32]);
    let cross_domain = LogSegment {
        storage_epoch: StorageEpoch::new(1),
        event_count: 1,
        event_root: LogEventRoot::from_bytes([0x23; 32]),
        compression: PayloadCompressionV1::None,
        body: LogBodyRef::External(content_in(
            other_domain,
            ObjectId::from_bytes([0x51; 32]),
            10,
        )),
    };
    assert_eq!(
        kernel
            .plan_log_append(
                &alice.caller(&kernel),
                target(LOG_RES),
                PROFILE,
                CanonicalSet::new(vec![alice_seg.id()]),
                cross_domain.clone(),
            )
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    let raw_cross = seal_raw_log(
        &kernel,
        &alice,
        LOG_RES,
        vec![alice_seg.id()],
        LogFact::AppendSegment(cross_domain),
        policy,
    );
    assert_eq!(
        kernel.retain_history_candidate(&raw_cross).err(),
        Some(RuleError::InvalidResourceMetadata)
    );

    // 4. Unanchored segment (Bob references only Alice's segment, neither genesis nor Bob's chain)
    let unanchored = segment(1, 1, 0x24, b"unanchored");
    assert_eq!(
        kernel
            .plan_log_append(
                &bob.caller(&kernel),
                target(LOG_RES),
                PROFILE,
                CanonicalSet::new(vec![alice_seg.id()]),
                unanchored.clone(),
            )
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    let raw_unanchored = seal_raw_log(
        &kernel,
        &bob,
        LOG_RES,
        vec![alice_seg.id()],
        LogFact::AppendSegment(unanchored),
        policy,
    );
    assert_eq!(
        kernel.retain_history_candidate(&raw_unanchored).err(),
        Some(RuleError::InvalidResourceMetadata)
    );

    // 5. > MAX_LOG_SEGMENT_PARENTS
    let mut nine_parents = vec![genesis.id(), alice_seg.id()];
    for i in 0..7_u8 {
        let extra = commit_log_segment(
            &mut kernel,
            &alice,
            LOG_RES,
            vec![*nine_parents.last().unwrap()],
            segment(1, 1, 0x40 + i, &[i]),
            0x40 + i,
        );
        nine_parents.push(extra.id());
    }
    assert_eq!(nine_parents.len(), MAX_LOG_SEGMENT_PARENTS + 1);
    let too_many_parents = segment(1, 1, 0x25, b"too-many");
    assert_eq!(
        kernel
            .plan_log_append(
                &alice.caller(&kernel),
                target(LOG_RES),
                PROFILE,
                CanonicalSet::new(nine_parents.clone()),
                too_many_parents.clone(),
            )
            .err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    let raw_many = seal_raw_log(
        &kernel,
        &alice,
        LOG_RES,
        nine_parents,
        LogFact::AppendSegment(too_many_parents),
        policy,
    );
    assert_eq!(
        kernel.retain_history_candidate(&raw_many).err(),
        Some(RuleError::InvalidResourceMetadata)
    );

    // 6. Genesis AppendSegment and Non-Genesis Initialize
    let bad_gen = seal_raw_log(
        &kernel,
        &owner,
        LOG_RES_4,
        vec![],
        LogFact::AppendSegment(segment(1, 1, 0x26, b"bad-gen")),
        policy,
    );
    assert_eq!(
        kernel.retain_history_candidate(&bad_gen).err(),
        Some(RuleError::InvalidResourceMetadata)
    );
    let bad_non_gen_init = seal_raw_log(
        &kernel,
        &owner,
        LOG_RES,
        vec![genesis.id()],
        LogFact::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        },
        policy,
    );
    assert_eq!(
        kernel.retain_history_candidate(&bad_non_gen_init).err(),
        Some(RuleError::InvalidResourceMetadata)
    );

    // 7. Cross-kind confusion
    let file_fact = resource_fact(
        &kernel,
        &owner,
        FILE_RES,
        vec![],
        ResourceMetadata::File(replica_kernel::files::FileVersion {
            content: content(ObjectId::from_bytes([0x61; 32]), 0),
            adopted_from: None,
            write_policy: Some(ResourceWritePolicy::DomainEditors),
        }),
    );
    kernel.retain_history_candidate(&file_fact).unwrap();
    let log_handle = kernel
        .open_read(&owner.caller(&kernel), DOMAIN, LOG_RES, &[])
        .unwrap();
    let file_handle = kernel
        .open_read(&owner.caller(&kernel), DOMAIN, FILE_RES, &[])
        .unwrap();
    assert_eq!(
        kernel.file_history(&log_handle).err(),
        Some(RuleError::WrongResourceKind)
    );
    assert_eq!(
        kernel.directory_view(&log_handle).err(),
        Some(RuleError::WrongResourceKind)
    );
    assert_eq!(
        kernel
            .open_file_read(
                &owner.caller(&kernel),
                FileReadRequest {
                    target: target(LOG_RES),
                    version: genesis.id(),
                    proofs: &[],
                },
            )
            .err(),
        Some(RuleError::WrongResourceKind)
    );
    assert_eq!(
        kernel.log_history(&file_handle).err(),
        Some(RuleError::WrongResourceKind)
    );
    assert_eq!(
        kernel.log_author_tips(&file_handle, owner.subject()).err(),
        Some(RuleError::WrongResourceKind)
    );
    assert_eq!(
        kernel.read_log_fact(&file_handle, file_fact.id()).err(),
        Some(RuleError::WrongResourceKind)
    );
    assert_eq!(
        kernel
            .plan_log_append(
                &owner.caller(&kernel),
                target(FILE_RES),
                PROFILE,
                CanonicalSet::new(vec![file_fact.id()]),
                segment(1, 1, 0x27, b"wrong-kind"),
            )
            .err(),
        Some(RuleError::WrongResourceKind)
    );
}
