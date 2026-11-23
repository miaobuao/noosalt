use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::task::{Context, Waker};

use peer_workflows::{
    DomainControlDiscovery, IntentError, ReplicaDomainControlRound, ReplicaDomainControlRoundInput,
    ReplicaDomainControlStep,
};
use protocol_crypto::DomainIndexKey;
use protocol_types::control::ControlScope;
use protocol_types::seal::{HistorySeal, HistorySealIndex};
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::replication::ReplicaDomainControlResponse;
use replica_kernel::repository::RepositoryError;
use replica_kernel::{
    Appointment, ControlRecord, ControlTransition, Request, RuleError, SignedRequest,
};

use super::*;

const EST_DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xee; 32]);

fn copy_repository(repository: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
fn sign_domain_control_on(
    domain: AccessDomainId,
    predecessor: DomainControlId,
    term: u64,
    requester_ref: DeviceRef,
    requester_device: &DeviceSigningKey,
    host_ref: DeviceRef,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: HistorySeal,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let request = Request {
        scope: ControlScope::Domain(domain),
        predecessor,
        term,
        requester: requester_ref,
        nonce: IntentNonce::from_bytes([nonce; 32]),
        action: DomainProposal { change, seal },
    };
    ControlRecord::sign(
        SignedRequest::sign(request, requester_device).unwrap(),
        host_ref,
        manager,
    )
    .unwrap()
}

fn domain_genesis_for(
    domain: AccessDomainId,
    owner: &Actor,
    manager: &ManagementSigningKey,
    nonce: u8,
) -> DomainGenesis {
    let owner_ref = DeviceRef {
        subject: owner.subject,
        control: owner.genesis.id(),
    };
    DomainGenesis::sign(
        domain,
        owner_ref,
        Appointment::new(0, owner.subject, manager).unwrap(),
        owner_ref,
        DomainIndexKey::from_bytes(domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([nonce; 32]),
        &owner.device,
    )
    .unwrap()
}

fn response_for_evidence(
    session: &Session,
    domain: AccessDomainId,
    id: DomainControlId,
) -> ReplicaDomainControlResponse {
    match session
        .local_control_evidence(ControlEvidenceKey::Domain(domain, id))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::DomainGenesis(genesis) => ReplicaDomainControlResponse::Genesis(genesis),
        ControlEvidence::DomainControl(record) => ReplicaDomainControlResponse::Control(record),
        ControlEvidence::DomainRecovery(recovery) => {
            ReplicaDomainControlResponse::Recovery(recovery)
        }
        other => panic!("unexpected control evidence for {id:?}: {other:?}"),
    }
}

fn init_users_repo(actors: &[&Actor], seed: u8) -> TestRepository {
    let mut session = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(seed),
    )
    .unwrap();
    for actor in actors {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(seed.wrapping_add(1)),
            )
            .unwrap();
    }
    let (_, repository) = snapshot(session);
    repository
}

struct DiamondSet {
    ids: [DomainControlId; 5],
    replies: [ReplicaDomainControlResponse; 5],
    /// Order in which DFS visits [node 2, node 3] must satisfy ids[2] < ids[3].
    _marker: (),
}

struct Fixtures {
    actors: [Actor; 4], // 0=Alice, 1=Bob (receiver), 2=Carol, 3=Dave
    /// Source kernel holding all actors & controls for authenticated link creation.
    link_source: Session,
    base_s0: TestRepository,
    s0_ids: [DomainControlId; 4],
    s0_replies: [ReplicaDomainControlResponse; 4],

    base_s1: TestRepository,
    s1_empty: DiamondSet,
    s1_waiting: DiamondSet,

    base_s2: TestRepository,
    s2_ids: [DomainControlId; 3],
    s2_replies: [ReplicaDomainControlResponse; 3],

    base_s3: TestRepository,
    /// [est_node0, est_node1(handoff_dave/c1), est_node2(handoff_dave_tip), uninit_gen3, uninit_add_carol4]
    s3_k0_wrong_genesis: DomainControlId,
    s3_uninit_ids: [DomainControlId; 2],
    s3_uninit_replies: [ReplicaDomainControlResponse; 2],
    s3_est_base_id: DomainControlId,
    s3_forged: (DomainControlId, ReplicaDomainControlResponse),
    s3_handoff_ids: [DomainControlId; 2],
    s3_handoff_replies: [ReplicaDomainControlResponse; 2],
    s3_ext_control_id: DomainControlId,
    s3_ext_control_reply: ReplicaDomainControlResponse,
    s3_ext_mut_record: ControlRecord<DomainProposal>,
    carol_retire: ControlRecord<DeviceChanges>,
}

impl Fixtures {
    fn new() -> Self {
        let actors = [
            Actor::new(10),
            Actor::new(30),
            Actor::new(50),
            Actor::new(70),
        ];
        let alice = &actors[0];
        let bob = &actors[1];
        let carol = &actors[2];
        let dave = &actors[3];

        let mut link_source = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        for actor in &actors {
            link_source
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(actor.genesis.clone()),
                        expected_user: actor.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0xf1),
                )
                .unwrap();
        }
        let alice_ref = DeviceRef {
            subject: alice.subject,
            control: alice.genesis.id(),
        };
        let carol_ref = DeviceRef {
            subject: carol.subject,
            control: carol.genesis.id(),
        };
        let dave_ref = DeviceRef {
            subject: dave.subject,
            control: dave.genesis.id(),
        };

        let base_s0 = init_users_repo(&[alice, bob], 0x10);
        let mut s0_src = ResourceSession::open(
            copy_repository(&base_s0),
            STORE,
            store_key(),
            &mut Entropy(0x11),
        )
        .unwrap();
        s0_src
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(carol.genesis.clone()),
                    expected_user: carol.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0x12),
            )
            .unwrap();
        let s0_mgr0 =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x13))
                .unwrap();
        let s0_n0 = domain_genesis_for(DOMAIN, alice, &s0_mgr0, 0x14);
        let s0_n0_id = s0_n0.id();
        s0_src
            .apply_control(
                ControlTransition::CreateDomain(Box::new(s0_n0)),
                &mut Entropy(0x15),
            )
            .unwrap();
        let s0_n1 = sign_domain_control_on(
            DOMAIN,
            s0_n0_id,
            0,
            alice_ref,
            &alice.device,
            alice_ref,
            &s0_mgr0,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Editor),
            },
            HistorySeal::empty(DOMAIN),
            0x16,
        );
        let s0_n1_id = DomainControlId::from_object_id(s0_n1.object_id());
        s0_src
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(s0_n1)),
                &mut Entropy(0x17),
            )
            .unwrap();
        let s0_n2 = sign_domain_control_on(
            DOMAIN,
            s0_n1_id,
            0,
            alice_ref,
            &alice.device,
            alice_ref,
            &s0_mgr0,
            DomainChange::SetMember {
                user: carol.subject.user,
                role: Some(Role::Manager {
                    editors: true,
                    viewers: true,
                }),
            },
            HistorySeal::empty(DOMAIN),
            0x18,
        );
        let s0_n2_id = DomainControlId::from_object_id(s0_n2.object_id());
        s0_src
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(s0_n2)),
                &mut Entropy(0x19),
            )
            .unwrap();
        let s0_mgr1 =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x1a))
                .unwrap();
        let s0_n3 = sign_domain_control_on(
            DOMAIN,
            s0_n2_id,
            0,
            alice_ref,
            &alice.device,
            alice_ref,
            &s0_mgr0,
            DomainChange::Handoff {
                manager: Appointment::new(1, carol.subject, &s0_mgr1).unwrap(),
                host: carol_ref,
            },
            HistorySeal::empty(DOMAIN),
            0x1b,
        );
        let s0_n3_id = DomainControlId::from_object_id(s0_n3.object_id());
        s0_src
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(s0_n3)),
                &mut Entropy(0x1c),
            )
            .unwrap();
        let s0_ids = [s0_n0_id, s0_n1_id, s0_n2_id, s0_n3_id];
        let s0_replies = s0_ids.map(|id| response_for_evidence(&s0_src, DOMAIN, id));

        let build_diamond = |seed: u8, non_empty_seal: bool| -> (TestRepository, DiamondSet) {
            let mut base_session = ResourceSession::open(
                init_users_repo(&[alice, bob], seed),
                STORE,
                store_key(),
                &mut Entropy(seed.wrapping_add(1)),
            )
            .unwrap();
            let mgr =
                ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(seed))
                    .unwrap();
            let dom_gen = domain_genesis_for(DOMAIN, alice, &mgr, seed);
            base_session
                .apply_control(
                    ControlTransition::CreateDomain(Box::new(dom_gen)),
                    &mut Entropy(seed),
                )
                .unwrap();
            set_member_ready(
                &mut base_session,
                alice,
                &mgr,
                bob.subject.user,
                Some(Role::Editor),
                vec![],
                seed.wrapping_add(1),
            );
            let n0_id = base_session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap();
            let (base_session, base_repo) = snapshot(base_session);
            let mut src = ResourceSession::open(
                copy_repository(&base_repo),
                STORE,
                store_key(),
                &mut Entropy(seed.wrapping_add(4)),
            )
            .unwrap();
            drop(base_session);

            let (n1_change, n1_evidence) = if non_empty_seal {
                let fact = file(
                    src.kernel().unwrap(),
                    alice,
                    vec![],
                    seed.wrapping_add(0x30),
                );
                src.retain_history_candidate(fact.original(), &mut Entropy(seed.wrapping_add(4)))
                    .unwrap();
                let evidence = seal_index(src.kernel().unwrap(), vec![fact.id()]);
                (DomainChange::Seal, evidence)
            } else {
                (
                    DomainChange::SetMember {
                        user: bob.subject.user,
                        role: Some(Role::Viewer),
                    },
                    HistorySealIndex::empty(DOMAIN),
                )
            };
            let n1 = sign_domain_control_on(
                DOMAIN,
                n0_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &mgr,
                n1_change,
                n1_evidence.commitment(),
                seed.wrapping_add(5),
            );
            let n1_id = DomainControlId::from_object_id(n1.object_id());
            src.apply_control(
                ControlTransition::ObserveDomain(Box::new(n1)),
                &mut Entropy(seed.wrapping_add(6)),
            )
            .unwrap();

            let b_a = sign_domain_control_on(
                DOMAIN,
                n1_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &mgr,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: Some(Role::Manager {
                        editors: true,
                        viewers: true,
                    }),
                },
                HistorySeal::empty(DOMAIN),
                seed.wrapping_add(7),
            );
            let b_b = sign_domain_control_on(
                DOMAIN,
                n1_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &mgr,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: None,
                },
                HistorySeal::empty(DOMAIN),
                seed.wrapping_add(8),
            );
            let b_a_id = DomainControlId::from_object_id(b_a.object_id());
            let b_b_id = DomainControlId::from_object_id(b_b.object_id());
            let (n2_id, n3_id) = if b_a_id < b_b_id {
                (b_a_id, b_b_id)
            } else {
                (b_b_id, b_a_id)
            };
            for rec in [b_a, b_b] {
                src.apply_control(
                    ControlTransition::ObserveDomain(Box::new(rec)),
                    &mut Entropy(seed.wrapping_add(9)),
                )
                .unwrap();
            }
            src.finish_domain(
                DOMAIN,
                n1_id,
                &n1_evidence,
                &mut Entropy(seed.wrapping_add(9)),
            )
            .unwrap();

            let rec_mgr = ManagementSigningKey::generate(
                ControlScope::Domain(DOMAIN),
                &mut Entropy(seed.wrapping_add(12)),
            )
            .unwrap();
            let rec = DomainRecovery::sign(
                DomainRecovery {
                    domain: DOMAIN,
                    owner: alice.subject.user,
                    parents: CanonicalSet::new(vec![n2_id, n3_id]),
                    selected: n1_id,
                    manager: Appointment::new(1, alice.subject, &rec_mgr).unwrap(),
                    host: alice_ref,
                    nonce: IntentNonce::from_bytes([seed.wrapping_add(10); 32]),
                    signature: Ed25519Signature::from_bytes([0; 64]),
                },
                &alice.root,
            )
            .unwrap();
            let rec_id = rec.id();
            src.apply_control(
                ControlTransition::RecoverDomain(Box::new(rec)),
                &mut Entropy(seed.wrapping_add(11)),
            )
            .unwrap();

            let ids = [n0_id, n1_id, n2_id, n3_id, rec_id];
            let replies = ids.map(|id| response_for_evidence(&src, DOMAIN, id));
            (
                base_repo,
                DiamondSet {
                    ids,
                    replies,
                    _marker: (),
                },
            )
        };

        let (base_s1, s1_empty) = build_diamond(0x20, false);
        let (_, s1_waiting) = build_diamond(0x20, true);
        assert_eq!(s1_empty.ids[0], s1_waiting.ids[0]);

        let (base_s2, s2_ids, s2_replies) = {
            let mut s2_base = ResourceSession::open(
                init_users_repo(&[alice, bob], 0x40),
                STORE,
                store_key(),
                &mut Entropy(0x41),
            )
            .unwrap();
            let mgr =
                ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x42))
                    .unwrap();
            let dom_gen = domain_genesis_for(DOMAIN, alice, &mgr, 0x43);
            let gen_id = dom_gen.id();
            s2_base
                .apply_control(
                    ControlTransition::CreateDomain(Box::new(dom_gen)),
                    &mut Entropy(0x44),
                )
                .unwrap();
            let n0 = sign_domain_control_on(
                DOMAIN,
                gen_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &mgr,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: Some(Role::Editor),
                },
                HistorySeal::empty(DOMAIN),
                0x45,
            );
            let n0_id = DomainControlId::from_object_id(n0.object_id());
            s2_base
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(n0)),
                    &mut Entropy(0x46),
                )
                .unwrap();
            s2_base
                .finish_domain(
                    DOMAIN,
                    n0_id,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x47),
                )
                .unwrap();
            let (_, base_s2) = snapshot(s2_base);
            let mut s2_src = ResourceSession::open(
                copy_repository(&base_s2),
                STORE,
                store_key(),
                &mut Entropy(0x48),
            )
            .unwrap();
            let n1 = sign_domain_control_on(
                DOMAIN,
                n0_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &mgr,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: Some(Role::Viewer),
                },
                HistorySeal::empty(DOMAIN),
                0x49,
            );
            let n1_id = DomainControlId::from_object_id(n1.object_id());
            s2_src
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(n1)),
                    &mut Entropy(0x4a),
                )
                .unwrap();
            let n2 = sign_domain_control_on(
                DOMAIN,
                n1_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &mgr,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: Some(Role::Editor),
                },
                HistorySeal::empty(DOMAIN),
                0x4b,
            );
            let n2_id = DomainControlId::from_object_id(n2.object_id());
            s2_src
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(n2)),
                    &mut Entropy(0x4c),
                )
                .unwrap();
            let ids = [n0_id, n1_id, n2_id];
            let replies = ids.map(|id| response_for_evidence(&s2_src, DOMAIN, id));
            (base_s2, ids, replies)
        };

        let (
            base_s3,
            s3_k0_wrong_genesis,
            s3_uninit_ids,
            s3_uninit_replies,
            s3_est_base_id,
            s3_forged,
            s3_handoff_ids,
            s3_handoff_replies,
            s3_ext_control_id,
            s3_ext_control_reply,
            s3_ext_mut_record,
        ) = {
            let mut est_base = ResourceSession::open(
                init_users_repo(&[alice, bob, carol], 0x60),
                STORE,
                store_key(),
                &mut Entropy(0x61),
            )
            .unwrap();
            let est_mgr0 = ManagementSigningKey::generate(
                ControlScope::Domain(EST_DOMAIN),
                &mut Entropy(0x62),
            )
            .unwrap();
            let est_gen = domain_genesis_for(EST_DOMAIN, alice, &est_mgr0, 0x63);
            let est_gen_id = est_gen.id();
            est_base
                .apply_control(
                    ControlTransition::CreateDomain(Box::new(est_gen)),
                    &mut Entropy(0x64),
                )
                .unwrap();
            let est_add_bob = sign_domain_control_on(
                EST_DOMAIN,
                est_gen_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &est_mgr0,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: Some(Role::Editor),
                },
                HistorySeal::empty(EST_DOMAIN),
                0x65,
            );
            let est_add_bob_id = DomainControlId::from_object_id(est_add_bob.object_id());
            est_base
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(est_add_bob)),
                    &mut Entropy(0x66),
                )
                .unwrap();
            est_base
                .finish_domain(
                    EST_DOMAIN,
                    est_add_bob_id,
                    &HistorySealIndex::empty(EST_DOMAIN),
                    &mut Entropy(0x67),
                )
                .unwrap();
            let est_add_carol = sign_domain_control_on(
                EST_DOMAIN,
                est_add_bob_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &est_mgr0,
                DomainChange::SetMember {
                    user: carol.subject.user,
                    role: Some(Role::Manager {
                        editors: true,
                        viewers: true,
                    }),
                },
                HistorySeal::empty(EST_DOMAIN),
                0x68,
            );
            let est_add_carol_id = DomainControlId::from_object_id(est_add_carol.object_id());
            est_base
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(est_add_carol)),
                    &mut Entropy(0x69),
                )
                .unwrap();
            est_base
                .finish_domain(
                    EST_DOMAIN,
                    est_add_carol_id,
                    &HistorySealIndex::empty(EST_DOMAIN),
                    &mut Entropy(0x6a),
                )
                .unwrap();
            let est_mgr1 = ManagementSigningKey::generate(
                ControlScope::Domain(EST_DOMAIN),
                &mut Entropy(0x6b),
            )
            .unwrap();
            let est_node0 = sign_domain_control_on(
                EST_DOMAIN,
                est_add_carol_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &est_mgr0,
                DomainChange::Handoff {
                    manager: Appointment::new(1, carol.subject, &est_mgr1).unwrap(),
                    host: carol_ref,
                },
                HistorySeal::empty(EST_DOMAIN),
                0x6c,
            );
            let est_node0_id = DomainControlId::from_object_id(est_node0.object_id());
            est_base
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(est_node0)),
                    &mut Entropy(0x6d),
                )
                .unwrap();
            est_base
                .finish_domain(
                    EST_DOMAIN,
                    est_node0_id,
                    &HistorySealIndex::empty(EST_DOMAIN),
                    &mut Entropy(0x6e),
                )
                .unwrap();
            let (_, base_s3) = snapshot(est_base);

            // Uninitialized DOMAIN fixtures (Carol initialized so src can apply SetMember(Carol)).
            let mut uninit_src = ResourceSession::open(
                copy_repository(&base_s3),
                STORE,
                store_key(),
                &mut Entropy(0x70),
            )
            .unwrap();
            let uninit_mgr =
                ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x71))
                    .unwrap();
            let uninit_gen = domain_genesis_for(DOMAIN, alice, &uninit_mgr, 0x72);
            let uninit_gen_id = uninit_gen.id();
            uninit_src
                .apply_control(
                    ControlTransition::CreateDomain(Box::new(uninit_gen)),
                    &mut Entropy(0x73),
                )
                .unwrap();
            let uninit_add_carol = sign_domain_control_on(
                DOMAIN,
                uninit_gen_id,
                0,
                alice_ref,
                &alice.device,
                alice_ref,
                &uninit_mgr,
                DomainChange::SetMember {
                    user: carol.subject.user,
                    role: Some(Role::Manager {
                        editors: true,
                        viewers: true,
                    }),
                },
                HistorySeal::empty(DOMAIN),
                0x74,
            );
            let uninit_add_carol_id = DomainControlId::from_object_id(uninit_add_carol.object_id());
            uninit_src
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(uninit_add_carol)),
                    &mut Entropy(0x75),
                )
                .unwrap();
            let wrong_gen_id = domain_genesis_for(DOMAIN, alice, &uninit_mgr, 0x76).id();
            let s3_uninit_ids = [uninit_gen_id, uninit_add_carol_id];
            let s3_uninit_replies =
                s3_uninit_ids.map(|id| response_for_evidence(&uninit_src, DOMAIN, id));

            // Forged provenance record on EST_DOMAIN referencing un-synced Dave as next_host.
            let rogue_mgr = ManagementSigningKey::generate(
                ControlScope::Domain(EST_DOMAIN),
                &mut Entropy(0x77),
            )
            .unwrap();
            let dave_mgr = ManagementSigningKey::generate(
                ControlScope::Domain(EST_DOMAIN),
                &mut Entropy(0x78),
            )
            .unwrap();
            let forged_rec = sign_domain_control_on(
                EST_DOMAIN,
                est_node0_id,
                1,
                alice_ref,
                &alice.device,
                carol_ref,
                &rogue_mgr,
                DomainChange::Handoff {
                    manager: Appointment::new(2, dave.subject, &dave_mgr).unwrap(),
                    host: dave_ref,
                },
                HistorySeal::empty(EST_DOMAIN),
                0x79,
            );
            let forged_id = DomainControlId::from_object_id(forged_rec.object_id());

            // Valid EST_DOMAIN [SetMember(Dave), Handoff(Dave)] branch.
            let mut est_src = ResourceSession::open(
                copy_repository(&base_s3),
                STORE,
                store_key(),
                &mut Entropy(0x7a),
            )
            .unwrap();
            est_src
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(dave.genesis.clone()),
                        expected_user: dave.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x7b),
                )
                .unwrap();
            let est_add_dave = sign_domain_control_on(
                EST_DOMAIN,
                est_node0_id,
                1,
                alice_ref,
                &alice.device,
                carol_ref,
                &est_mgr1,
                DomainChange::SetMember {
                    user: dave.subject.user,
                    role: Some(Role::Manager {
                        editors: true,
                        viewers: true,
                    }),
                },
                HistorySeal::empty(EST_DOMAIN),
                0x7c,
            );
            let est_add_dave_id = DomainControlId::from_object_id(est_add_dave.object_id());
            est_src
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(est_add_dave)),
                    &mut Entropy(0x7d),
                )
                .unwrap();
            let est_handoff_dave = sign_domain_control_on(
                EST_DOMAIN,
                est_add_dave_id,
                1,
                alice_ref,
                &alice.device,
                carol_ref,
                &est_mgr1,
                DomainChange::Handoff {
                    manager: Appointment::new(2, dave.subject, &dave_mgr).unwrap(),
                    host: dave_ref,
                },
                HistorySeal::empty(EST_DOMAIN),
                0x7e,
            );
            let est_handoff_dave_id = DomainControlId::from_object_id(est_handoff_dave.object_id());
            est_src
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(est_handoff_dave)),
                    &mut Entropy(0x7f),
                )
                .unwrap();
            let s3_handoff_ids = [est_add_dave_id, est_handoff_dave_id];
            let s3_handoff_replies =
                s3_handoff_ids.map(|id| response_for_evidence(&est_src, EST_DOMAIN, id));

            // kind=4 single control & independent ExternalMutate control on EST_DOMAIN.
            let est_c1 = sign_domain_control_on(
                EST_DOMAIN,
                est_node0_id,
                1,
                alice_ref,
                &alice.device,
                carol_ref,
                &est_mgr1,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: Some(Role::Viewer),
                },
                HistorySeal::empty(EST_DOMAIN),
                0x80,
            );
            let est_c1_id = DomainControlId::from_object_id(est_c1.object_id());
            let ext_mut = sign_domain_control_on(
                EST_DOMAIN,
                est_node0_id,
                1,
                alice_ref,
                &alice.device,
                carol_ref,
                &est_mgr1,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: None,
                },
                HistorySeal::empty(EST_DOMAIN),
                0x81,
            );
            (
                base_s3,
                wrong_gen_id,
                s3_uninit_ids,
                s3_uninit_replies,
                est_node0_id,
                (
                    forged_id,
                    ReplicaDomainControlResponse::Control(Box::new(forged_rec)),
                ),
                s3_handoff_ids,
                s3_handoff_replies,
                est_c1_id,
                ReplicaDomainControlResponse::Control(Box::new(est_c1)),
                ext_mut,
            )
        };

        // Carol management-host device retirement record.
        let carol_replacement = DeviceSigningKey::generate(&mut Entropy(0x82)).unwrap();
        let carol_next_mgr = ManagementSigningKey::generate(
            ControlScope::User(carol.subject.user),
            &mut Entropy(0x85),
        )
        .unwrap();
        let carol_next_subject = Subject {
            user: carol.subject.user,
            device: DeviceSigner::device_id(&carol_replacement),
        };
        let carol_retire = user_record(
            carol,
            carol.genesis.id(),
            DeviceChanges {
                enroll: vec![
                    DeviceRegistration::sign(
                        carol.subject.user,
                        EndpointId::from_bytes([0x83; 32]),
                        [0x83; 32],
                        &carol_replacement,
                    )
                    .unwrap(),
                ],
                retire: CanonicalSet::new(vec![carol.subject.device]),
                next_manager: Some(
                    Appointment::new(1, carol_next_subject, &carol_next_mgr).unwrap(),
                ),
            },
            0x84,
        );

        Self {
            actors,
            link_source,
            base_s0,
            s0_ids,
            s0_replies,
            base_s1,
            s1_empty,
            s1_waiting,
            base_s2,
            s2_ids,
            s2_replies,
            base_s3,
            s3_k0_wrong_genesis,
            s3_uninit_ids,
            s3_uninit_replies,
            s3_est_base_id,
            s3_forged,
            s3_handoff_ids,
            s3_handoff_replies,
            s3_ext_control_id,
            s3_ext_control_reply,
            s3_ext_mut_record,
            carol_retire,
        }
    }

    fn connect(&self, receiver: &ResourceSession<impl Repository>) -> Link {
        connect(
            self.link_source.kernel().unwrap(),
            &self.actors[0],
            receiver.kernel().unwrap(),
            &self.actors[1],
        )
        .1
    }

    fn durable_and_settled_masks(
        &self,
        repository: &TestRepository,
        scenario: usize,
        target_kind: usize,
    ) -> (i64, i64) {
        let cold = ResourceSession::open(
            copy_repository(repository),
            STORE,
            store_key(),
            &mut Entropy(0xf5),
        )
        .unwrap();
        let kernel = cold.kernel().unwrap();
        let mut durable = 0_i64;
        let mut settled = 0_i64;
        let check_domain = |domain: AccessDomainId,
                            ids: &[DomainControlId],
                            offset: usize,
                            d: &mut i64,
                            s: &mut i64| {
            let Ok(auth) = kernel.authority(domain) else {
                return;
            };
            for (idx, id) in ids.iter().enumerate() {
                if auth.has_control(*id) {
                    *d |= 1_i64 << (offset + idx);
                }
                if auth.is_control_ready(*id).unwrap_or(false) {
                    *s |= 1_i64 << (offset + idx);
                }
            }
        };
        match scenario {
            0 => check_domain(DOMAIN, &self.s0_ids, 0, &mut durable, &mut settled),
            1 => {
                let ids = if target_kind == 1 {
                    &self.s1_waiting.ids
                } else {
                    &self.s1_empty.ids
                };
                check_domain(DOMAIN, ids, 0, &mut durable, &mut settled);
            }
            2 => check_domain(DOMAIN, &self.s2_ids, 0, &mut durable, &mut settled),
            3 => {
                let (n1, n2) = match target_kind {
                    2 => (self.s3_forged.0, None),
                    3 => (self.s3_handoff_ids[0], Some(self.s3_handoff_ids[1])),
                    _ => (self.s3_ext_control_id, None),
                };
                check_domain(
                    EST_DOMAIN,
                    &[self.s3_est_base_id, n1],
                    0,
                    &mut durable,
                    &mut settled,
                );
                if let Some(n2) = n2 {
                    check_domain(EST_DOMAIN, &[n2], 2, &mut durable, &mut settled);
                }
                check_domain(DOMAIN, &self.s3_uninit_ids, 3, &mut durable, &mut settled);
            }
            _ => unreachable!(),
        }
        (durable, settled)
    }
}

type Receiver = ResourceSession<AuditedRepository<FaultRepository>>;

struct Replay {
    receiver: Receiver,
    repository: TestRepository,
    audit: Audit,
    fault: Rc<Cell<Option<Fault>>>,
    link: Link,
    discovery: Option<DomainControlDiscovery>,
    round: Option<ReplicaDomainControlRound>,
    scenario: usize,
    target_kind: usize,
    pending: i64,
    blocked: bool,
    locked: bool,
    external_mut: bool,
    carol_retained: bool,
    dave_retained: bool,
    host_retired: bool,
    suspended: bool,
    awaiting_user: i64,
    commit_queue_len: usize,
    requested: Option<DomainControlId>,
    done: bool,
    result: i64,
}

impl Replay {
    fn open(
        repository: &TestRepository,
        audit: &Audit,
        fault: &Rc<Cell<Option<Fault>>>,
        seed: u8,
    ) -> Receiver {
        ResourceSession::open(
            AuditedRepository {
                inner: FaultRepository {
                    inner: repository.clone(),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            },
            STORE,
            store_key(),
            &mut Entropy(seed),
        )
        .unwrap()
    }

    fn new(fixtures: &Fixtures, scenario: usize) -> Self {
        let base = match scenario {
            0 => &fixtures.base_s0,
            1 => &fixtures.base_s1,
            2 => &fixtures.base_s2,
            3 => &fixtures.base_s3,
            _ => unreachable!(),
        };
        let repository = copy_repository(base);
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        let receiver = Self::open(&repository, &audit, &fault, 0xf3);
        let link = fixtures.connect(&receiver);
        let (discovery, round) = match scenario {
            0 => (
                Some(
                    receiver
                        .begin_domain_control_discovery(
                            &link.1,
                            &link.0,
                            DOMAIN,
                            Some(fixtures.s0_ids[0]),
                        )
                        .unwrap(),
                ),
                None,
            ),
            1 => (
                Some(
                    receiver
                        .begin_domain_control_discovery(&link.1, &link.0, DOMAIN, None)
                        .unwrap(),
                ),
                None,
            ),
            2 => (
                None,
                Some(
                    receiver
                        .begin_replica_domain_control_round(
                            &link.1,
                            &link.0,
                            DOMAIN,
                            None,
                            &CanonicalSet::new(vec![fixtures.s2_ids[2]]),
                        )
                        .unwrap(),
                ),
            ),
            3 => (
                Some(
                    receiver
                        .begin_domain_control_discovery(&link.1, &link.0, EST_DOMAIN, None)
                        .unwrap(),
                ),
                None,
            ),
            _ => unreachable!(),
        };
        audit.reads.set(0);
        audit.commits.set(0);
        Self {
            receiver,
            repository,
            audit,
            fault,
            link,
            discovery,
            round,
            scenario,
            target_kind: 0,
            pending: -1,
            blocked: false,
            locked: false,
            external_mut: false,
            carol_retained: scenario != 0,
            dave_retained: false,
            host_retired: false,
            suspended: false,
            awaiting_user: -1,
            commit_queue_len: 0,
            requested: None,
            done: false,
            result: -1,
        }
    }

    fn live(&self) -> bool {
        self.receiver.kernel().is_ok_and(|kernel| {
            kernel
                .check_device_session(&self.link.1, &self.link.0)
                .is_ok()
        })
    }

    fn round_live(&self) -> bool {
        if self.blocked {
            return true;
        }
        if let Some(round) = &self.round {
            let check = self
                .receiver
                .check_replica_domain_control_round(round, &self.link.1, &self.link.0)
                .is_ok();
            let mut inv = Box::pin(round.invalidated());
            let notified =
                Future::poll(inv.as_mut(), &mut Context::from_waker(Waker::noop())).is_ready();
            if !self.locked {
                assert_eq!(
                    check, !notified,
                    "round invalidation notification diverged from check"
                );
            }
            return check;
        }
        if let Some(discovery) = &self.discovery {
            let check = self
                .receiver
                .check_domain_control_discovery(discovery, &self.link.1, &self.link.0)
                .is_ok();
            let mut inv = Box::pin(discovery.invalidated());
            let notified =
                Future::poll(inv.as_mut(), &mut Context::from_waker(Waker::noop())).is_ready();
            if !self.locked {
                assert_eq!(
                    check, !notified,
                    "discovery invalidation notification diverged from check"
                );
            }
            return check;
        }
        self.live()
    }

    fn active_domain(&self) -> AccessDomainId {
        if self.scenario == 3 && matches!(self.target_kind, 0 | 1) && self.round.is_some() {
            DOMAIN
        } else if self.scenario == 3 {
            EST_DOMAIN
        } else {
            DOMAIN
        }
    }

    fn node_of(&self, fixtures: &Fixtures, id: DomainControlId) -> i64 {
        match self.scenario {
            0 => i64::try_from(
                fixtures
                    .s0_ids
                    .iter()
                    .position(|entry| *entry == id)
                    .unwrap(),
            )
            .unwrap(),
            1 => {
                let ids = if self.target_kind == 1 {
                    &fixtures.s1_waiting.ids
                } else {
                    &fixtures.s1_empty.ids
                };
                i64::try_from(ids.iter().position(|entry| *entry == id).unwrap()).unwrap()
            }
            2 => i64::try_from(
                fixtures
                    .s2_ids
                    .iter()
                    .position(|entry| *entry == id)
                    .unwrap(),
            )
            .unwrap(),
            3 => {
                if id == fixtures.s3_uninit_ids[0] {
                    3
                } else if id == fixtures.s3_uninit_ids[1] {
                    4
                } else if id == fixtures.s3_forged.0
                    || id == fixtures.s3_handoff_ids[0]
                    || id == fixtures.s3_ext_control_id
                {
                    1
                } else if id == fixtures.s3_handoff_ids[1] {
                    2
                } else if id == fixtures.s3_est_base_id {
                    0
                } else {
                    panic!("unknown scenario 3 node id {id:?}")
                }
            }
            _ => unreachable!(),
        }
    }

    fn unasked_id(node: usize) -> DomainControlId {
        DomainControlId::from_object_id(ObjectId::from_bytes(
            [0xd0 + u8::try_from(node).unwrap(); 32],
        ))
    }

    fn id_for(&self, fixtures: &Fixtures, node: usize) -> DomainControlId {
        match self.scenario {
            0 => fixtures
                .s0_ids
                .get(node)
                .copied()
                .unwrap_or_else(|| Self::unasked_id(node)),
            1 => {
                let ids = if self.target_kind == 1 {
                    &fixtures.s1_waiting.ids
                } else {
                    &fixtures.s1_empty.ids
                };
                ids[node]
            }
            2 => fixtures
                .s2_ids
                .get(node)
                .copied()
                .unwrap_or_else(|| Self::unasked_id(node)),
            3 => match (self.target_kind, node) {
                (0 | 1, 3) => fixtures.s3_uninit_ids[0],
                (1, 4) => fixtures.s3_uninit_ids[1],
                (2, 1) => fixtures.s3_forged.0,
                (3, 1) => fixtures.s3_handoff_ids[0],
                (3, 2) => fixtures.s3_handoff_ids[1],
                (4, 1) => fixtures.s3_ext_control_id,
                (_, 0) => fixtures.s3_est_base_id,
                _ => Self::unasked_id(node),
            },
            _ => unreachable!(),
        }
    }

    fn reply_for(&self, fixtures: &Fixtures, node: usize) -> ReplicaDomainControlResponse {
        match self.scenario {
            0 => fixtures
                .s0_replies
                .get(node)
                .cloned()
                .unwrap_or(ReplicaDomainControlResponse::Unavailable),
            1 => {
                if self.target_kind == 1 {
                    fixtures.s1_waiting.replies[node].clone()
                } else {
                    fixtures.s1_empty.replies[node].clone()
                }
            }
            2 => fixtures
                .s2_replies
                .get(node)
                .cloned()
                .unwrap_or(ReplicaDomainControlResponse::Unavailable),
            3 => match (self.target_kind, node) {
                (0 | 1, 3) => fixtures.s3_uninit_replies[0].clone(),
                (1, 4) => fixtures.s3_uninit_replies[1].clone(),
                (2, 1) => fixtures.s3_forged.1.clone(),
                (3, 1) => fixtures.s3_handoff_replies[0].clone(),
                (3, 2) => fixtures.s3_handoff_replies[1].clone(),
                (4, 1) => fixtures.s3_ext_control_reply.clone(),
                _ => ReplicaDomainControlResponse::Unavailable,
            },
            _ => unreachable!(),
        }
    }

    fn map_error(error: IntentError) -> i64 {
        match error {
            IntentError::RecoveryRequired => 10,
            IntentError::Rule(RuleError::StaleGeneration | RuleError::Locked) => 9,
            IntentError::Rule(
                RuleError::WrongScope
                | RuleError::Crypto(_)
                | RuleError::InvalidChange
                | RuleError::NotAuthorized
                | RuleError::WrongTerm
                | RuleError::WrongSubject
                | RuleError::WaitingSeal
                | RuleError::ManagementHostUnavailable
                | RuleError::MissingControl(_)
                | RuleError::DeviceRetired,
            ) => 0,
            IntentError::Repository(
                RepositoryError::Unavailable | RepositoryError::OutcomeUnknown,
            ) => 11,
            other => panic!("unexpected domain-control-round error: {other:?}"),
        }
    }

    fn expected_total_commits(&self, fixtures: &Fixtures) -> usize {
        match self.scenario {
            0 => 4,
            1 => {
                if self.target_kind == 1 {
                    0
                } else {
                    5
                }
            }
            2 => {
                let (durable, _) =
                    fixtures.durable_and_settled_masks(&self.repository, self.scenario, 0);
                if (durable & 2) != 0 { 1 } else { 2 }
            }
            3 => match self.target_kind {
                3 => 2,
                4 => 1,
                _ => 0,
            },
            _ => unreachable!(),
        }
    }

    fn start_round(&mut self, fixtures: &Fixtures, kind: usize) {
        let before = (self.audit.reads.get(), self.audit.commits.get());
        if self.scenario == 3 && kind == 5 {
            let outcome = self.receiver.begin_domain_control_discovery(
                &self.link.1,
                &self.link.0,
                DOMAIN,
                None,
            );
            assert_eq!(
                outcome.err(),
                Some(IntentError::Rule(RuleError::NotAuthorized))
            );
            assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
            self.result = 8;
            return;
        }
        let outcome = if self.scenario == 3 && kind <= 1 {
            let (anchor, seed) = if kind == 0 {
                (fixtures.s3_k0_wrong_genesis, fixtures.s3_uninit_ids[0])
            } else {
                (fixtures.s3_uninit_ids[0], fixtures.s3_uninit_ids[1])
            };
            self.receiver
                .begin_domain_control_discovery(&self.link.1, &self.link.0, DOMAIN, Some(anchor))
                .and_then(|disc| {
                    self.receiver.start_replica_domain_control_round(
                        disc,
                        &self.link.1,
                        &self.link.0,
                        &CanonicalSet::new(vec![seed]),
                    )
                })
        } else {
            let discovery = self.discovery.take().unwrap();
            let invalid_check = {
                let mut inv = Box::pin(discovery.invalidated());
                Future::poll(inv.as_mut(), &mut Context::from_waker(Waker::noop())).is_ready()
            };
            let seed = match (self.scenario, kind) {
                (0, 0) => fixtures.s0_ids[3],
                (1, 0) => fixtures.s1_empty.ids[4],
                (1, 1) => fixtures.s1_waiting.ids[4],
                (3, 2) => fixtures.s3_forged.0,
                (3, 3) => fixtures.s3_handoff_ids[1],
                (3, 4) => fixtures.s3_ext_control_id,
                _ => unreachable!(),
            };
            match self.receiver.start_replica_domain_control_round(
                discovery,
                &self.link.1,
                &self.link.0,
                &CanonicalSet::new(vec![seed]),
            ) {
                Ok(round) => {
                    assert!(!invalid_check);
                    Ok(round)
                }
                Err(error) => Err(error),
            }
        };
        assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
        match outcome {
            Ok(round) => {
                self.target_kind = kind;
                self.round = Some(round);
                self.result = 12;
            }
            Err(error) => {
                self.result = Self::map_error(error);
            }
        }
    }

    fn sync_participant(&mut self, fixtures: &Fixtures, u: usize) {
        let before_commits = self.audit.commits.get();
        let actor = if u == 0 {
            &fixtures.actors[2]
        } else {
            &fixtures.actors[3]
        };
        self.receiver
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0x90),
            )
            .unwrap();
        assert_eq!(self.audit.commits.get(), before_commits + 1);
        if u == 0 {
            self.carol_retained = true;
        } else {
            self.dave_retained = true;
        }
        self.result = 12;
    }

    fn retire_host(&mut self, fixtures: &Fixtures) {
        let before_commits = self.audit.commits.get();
        self.receiver
            .apply_control(
                ControlTransition::ObserveUser(Box::new(fixtures.carol_retire.clone())),
                &mut Entropy(0x91),
            )
            .unwrap();
        assert_eq!(self.audit.commits.get(), before_commits + 1);
        self.host_retired = true;
        self.suspended = true;
        self.result = 12;
    }

    fn advance(&mut self, fixtures: &Fixtures, kind: usize) {
        let before = (self.audit.reads.get(), self.audit.commits.get());
        if kind > 0 {
            assert!(self.scenario == 2 && kind <= 2);
            self.fault.set(Some(if kind == 1 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
        }
        let entering_first_commit = self.commit_queue_len == 0;
        let expected_total = self.expected_total_commits(fixtures);
        let round = self.round.as_mut().unwrap();
        let mut entropy = Entropy(0x70);
        let outcome = self.receiver.advance_replica_domain_control(
            round,
            &self.link.1,
            &self.link.0,
            &mut entropy,
        );
        match outcome {
            Ok(ReplicaDomainControlStep::Fetch(id)) => {
                assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
                assert!(self.fault.get().is_none());
                self.requested = Some(id);
                self.result = 1;
            }
            Ok(ReplicaDomainControlStep::NeedUserControl { user, .. }) => {
                assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
                assert!(self.fault.get().is_none());
                self.awaiting_user = if user == fixtures.actors[2].subject.user {
                    0
                } else {
                    1
                };
                self.result = 6;
            }
            Ok(ReplicaDomainControlStep::Settled(_)) => {
                assert_eq!(self.audit.commits.get(), before.1 + 1);
                self.awaiting_user = -1;
                self.commit_queue_len = if entering_first_commit {
                    expected_total - 1
                } else {
                    self.commit_queue_len - 1
                };
                self.result = 7;
            }
            Ok(ReplicaDomainControlStep::Retained(_)) => {
                self.awaiting_user = -1;
                self.commit_queue_len = if entering_first_commit {
                    expected_total - 1
                } else {
                    self.commit_queue_len - 1
                };
                self.result = 3;
            }
            Ok(ReplicaDomainControlStep::Complete) => {
                assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
                self.awaiting_user = -1;
                self.done = true;
                self.result = 4;
            }
            Err(error) => {
                let code = Self::map_error(error);
                if code == 11 {
                    assert_eq!(self.audit.commits.get(), before.1 + 1);
                    assert!(self.fault.get().is_none(), "commit fault did not fire");
                    self.pending = 1;
                    self.blocked = true;
                    if entering_first_commit {
                        self.commit_queue_len = expected_total;
                    }
                } else {
                    assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
                    if code == 0 {
                        self.awaiting_user = -1;
                    }
                }
                self.result = code;
            }
        }
    }

    fn supply(&mut self, fixtures: &Fixtures, kind: usize, node: usize) {
        let before = (self.audit.reads.get(), self.audit.commits.get());
        let expected = self.id_for(fixtures, node);
        let response = match kind {
            0 => self.reply_for(fixtures, node),
            1 => ReplicaDomainControlResponse::Unavailable,
            2 => ReplicaDomainControlResponse::Head(expected),
            _ => unreachable!(),
        };
        let round = self.round.as_mut().unwrap();
        let outcome = self.receiver.supply_replica_domain_control(
            round,
            &self.link.1,
            &self.link.0,
            expected,
            response,
        );
        assert_eq!(
            (self.audit.reads.get(), self.audit.commits.get()),
            before,
            "Phase 1 supply performed repository IO"
        );
        self.result = match outcome {
            Ok(ReplicaDomainControlRoundInput::Staged) => {
                if self.requested == Some(expected) {
                    self.requested = None;
                }
                2
            }
            Ok(ReplicaDomainControlRoundInput::Retained) => 3,
            Ok(ReplicaDomainControlRoundInput::Unavailable) => 5,
            Err(error) => Self::map_error(error),
        };
    }

    fn apply(&mut self, fixtures: &Fixtures, [action, arg1, arg2, extra]: [i64; 4]) {
        assert_eq!(extra, 0);
        let arg1 = usize::try_from(arg1).unwrap();
        let arg2 = usize::try_from(arg2).unwrap();
        match action {
            1 => self.advance(fixtures, arg1),
            2 => self.supply(fixtures, arg1, arg2),
            3 => self.start_round(fixtures, arg1),
            4 => self.sync_participant(fixtures, arg1),
            5 => self.retire_host(fixtures),
            6 => {
                self.receiver.recover(&mut Entropy(0x71)).unwrap();
                self.pending = -1;
                self.blocked = false;
                self.result = 12;
            }
            7 => {
                self.receiver = Self::open(&self.repository, &self.audit, &self.fault, 0xf4);
                self.pending = -1;
                self.blocked = false;
                self.result = 12;
            }
            8 => {
                self.link = fixtures.connect(&self.receiver);
                self.round = Some(
                    self.receiver
                        .begin_replica_domain_control_round(
                            &self.link.1,
                            &self.link.0,
                            DOMAIN,
                            None,
                            &CanonicalSet::new(vec![fixtures.s2_ids[2]]),
                        )
                        .unwrap(),
                );
                self.commit_queue_len = 0;
                self.requested = None;
                self.result = 12;
            }
            9 => {
                self.link.1.close();
                self.result = 12;
            }
            10 => {
                self.receiver.lock().unwrap();
                self.locked = true;
                self.result = 12;
            }
            11 => {
                let bob = &fixtures.actors[1];
                self.receiver.unlock(bob.subject, &bob.device).unwrap();
                self.locked = false;
                self.result = 12;
            }
            12 => {
                let before_commits = self.audit.commits.get();
                self.receiver
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(
                            fixtures.s3_ext_mut_record.clone(),
                        )),
                        &mut Entropy(0x92),
                    )
                    .unwrap();
                assert_eq!(self.audit.commits.get(), before_commits + 1);
                self.external_mut = true;
                self.result = 12;
            }
            _ => panic!("unknown domain-control-round action: {action}"),
        }
        let _ = self.active_domain();
    }

    fn observation(&self, fixtures: &Fixtures) -> [i64; 11] {
        let (durable, settled) =
            fixtures.durable_and_settled_masks(&self.repository, self.scenario, self.target_kind);
        let requested = self.requested.map_or(-1, |id| self.node_of(fixtures, id));
        let live = self.live();
        let round_live = self.round_live();
        let status_flags = i64::from(self.pending != -1)
            + 2 * i64::from(self.blocked)
            + 4 * i64::from(live)
            + 8 * i64::from(round_live);
        let dep_flags = i64::from(self.carol_retained)
            + 2 * i64::from(self.dave_retained)
            + 4 * i64::from(self.host_retired)
            + 8 * i64::from(self.suspended);
        let established = self
            .receiver
            .kernel()
            .is_ok_and(|kernel| kernel.authority(DOMAIN).is_ok())
            || (self.scenario != 0);
        let mode_flags = i64::from(established)
            + 2 * i64::from(self.locked)
            + 4 * i64::from(self.external_mut)
            + 8 * i64::from(self.done);
        let phase_code = if self.round.is_none() && !self.done {
            0
        } else if self.done {
            4
        } else if self.awaiting_user != -1 {
            2
        } else if self.commit_queue_len > 0 {
            3
        } else {
            1
        };
        [
            durable,
            settled,
            requested,
            self.awaiting_user,
            i64::try_from(self.audit.commits.get()).unwrap(),
            status_flags,
            dep_flags,
            mode_flags,
            self.result,
            i64::try_from(self.target_kind).unwrap(),
            phase_code,
        ]
    }
}

#[test]
#[ignore = "requires TLC domain-control-round graph; run verification/domain-control/check.mjs"]
fn replays_tlc_domain_control_round_graph() {
    let path = std::env::var_os("NOOSALT_DOMAIN_CONTROL_ROUND_TRACES")
        .expect("missing TLC domain-control-round trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let scenario = usize::try_from(trace[0].event[1]).unwrap();
        assert!(scenario < 4);
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "domain-control-round observation mismatch at scenario {scenario} trace step {index} line {} event {:?}",
                step.line,
                step.event
            );
        }
    });
    assert!(counts.traces > 4 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} domain-control-round transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
