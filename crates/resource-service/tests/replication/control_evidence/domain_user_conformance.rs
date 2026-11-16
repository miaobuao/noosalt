use std::future::Future;
use std::pin::pin;
use std::task::{Context, Waker};

use resource_core::authority::{DomainGenesis, DomainProposal};
use resource_core::identity::{DeviceRegistration, UserGenesis, UserRecovery};
use resource_core::replication::ReplicaDomainUserControlResponse;
use resource_core::repository::RepositoryError;
use resource_core::{
    Appointment, ControlRecord, ReplicaDomainControlView, Request, SignedRequest, Subject,
};
use resource_crypto::{DomainIndexKey, ManagementSigningKey};
use resource_identity::RecoveryCard;
use resource_service::{
    KeyHostInteraction, ProtectedStoreKey, RecoveryMaterial, RecoveryMaterialError,
    RecoveryMaterialHost, RecoveryMaterialReceipt, RecoverySetupRequest, ResourceHost,
};
use resource_types::control::ControlScope;
use resource_types::replication::ReplicaDomainUserControlRequest;

use super::*;

const OTHER_DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xde; 32]);

fn copy_repository(repository: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    }
}

fn enroll_record(
    actor: &Actor,
    predecessor: UserControlId,
    seed: u8,
) -> ControlRecord<DeviceChanges> {
    let key = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
    user_record(
        actor,
        predecessor,
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    actor.subject.user,
                    EndpointId::from_bytes([seed; 32]),
                    [seed; 32],
                    &key,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        seed,
    )
}

struct Fixtures {
    actors: [Actor; 6], // 0=Alice, 1=Bob, 2=Carol, 3=Dave (removed), 4=Erin (unsynced), 5=Mallory (other-space)
    server_base: TestRepository,
    client_base: TestRepository,
    carol_b1: ControlRecord<DeviceChanges>,
    carol_b2: ControlRecord<DeviceChanges>,
    carol_rec: UserRecovery,
    carol_bad_profile_gen: UserGenesis,
    bob_c1: ControlRecord<DeviceChanges>,
    bob_c2: ControlRecord<DeviceChanges>,
    unknown_id: UserControlId,
}

impl Fixtures {
    fn new() -> Self {
        let actors = [
            Actor::new(10),
            Actor::new(30),
            Actor::new(50),
            Actor::new(70),
            Actor::new(90),
            Actor::new(110),
        ];
        let [alice, bob, carol, dave, erin, mallory] = &actors;

        let mut server = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        for actor in [alice, bob, carol, dave, mallory] {
            server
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
        let mgr = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0))
            .unwrap();
        let dom_gen = DomainGenesis::sign(
            DOMAIN,
            alice.reference(server.kernel().unwrap()),
            Appointment::new(0, alice.subject, &mgr).unwrap(),
            alice.reference(server.kernel().unwrap()),
            DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
            IntentNonce::from_bytes([0; 32]),
            &alice.device,
        )
        .unwrap();
        server
            .apply_control(
                ControlTransition::CreateDomain(Box::new(dom_gen)),
                &mut Entropy(0xf2),
            )
            .unwrap();
        for u in [bob.subject.user, carol.subject.user, dave.subject.user] {
            set_member_ready(
                &mut server,
                alice,
                &mgr,
                u,
                Some(Role::Viewer),
                vec![],
                u.as_bytes()[0],
            );
        }
        set_member_ready(
            &mut server,
            alice,
            &mgr,
            dave.subject.user,
            None,
            vec![],
            0x77,
        );
        set_member(
            &mut server,
            alice,
            &mgr,
            erin.subject.user,
            Some(Role::Viewer),
            vec![],
            0x78,
        );
        let other_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(OTHER_DOMAIN), &mut Entropy(0xe1))
                .unwrap();
        let other_gen = DomainGenesis::sign(
            OTHER_DOMAIN,
            alice.reference(server.kernel().unwrap()),
            Appointment::new(0, alice.subject, &other_mgr).unwrap(),
            alice.reference(server.kernel().unwrap()),
            DomainIndexKey::from_bytes(OTHER_DOMAIN, [0x32; 32]).commitment(),
            IntentNonce::from_bytes([1; 32]),
            &alice.device,
        )
        .unwrap();
        server
            .apply_control(
                ControlTransition::CreateDomain(Box::new(other_gen)),
                &mut Entropy(0xf3),
            )
            .unwrap();
        let add_mal = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(OTHER_DOMAIN),
                    predecessor: server
                        .kernel()
                        .unwrap()
                        .authority(OTHER_DOMAIN)
                        .unwrap()
                        .current_control()
                        .unwrap(),
                    term: 0,
                    requester: alice.reference(server.kernel().unwrap()),
                    nonce: IntentNonce::from_bytes([0x7d; 32]),
                    action: DomainProposal {
                        change: DomainChange::SetMember {
                            user: mallory.subject.user,
                            role: Some(Role::Viewer),
                        },
                        seal: seal_index(server.kernel().unwrap(), vec![]).commitment(),
                    },
                },
                &alice.device,
            )
            .unwrap(),
            alice.reference(server.kernel().unwrap()),
            &other_mgr,
        )
        .unwrap();
        server
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(add_mal)),
                &mut Entropy(0xf4),
            )
            .unwrap();
        let (_, server_base) = snapshot(server);

        let client_base = Self::build_client_base(alice, bob);

        let carol_b1 = enroll_record(carol, carol.genesis.id(), 0x51);
        let carol_b2 = enroll_record(carol, carol.genesis.id(), 0x52);
        let carol_b1_id = UserControlId::from_object_id(carol_b1.object_id());
        let carol_b2_id = UserControlId::from_object_id(carol_b2.object_id());
        let carol_mgr = ManagementSigningKey::generate(
            ControlScope::User(carol.subject.user),
            &mut Entropy(0x53),
        )
        .unwrap();
        let carol_rec = UserRecovery::sign(
            CanonicalSet::new(vec![carol_b1_id, carol_b2_id]),
            carol_b1_id,
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, carol.subject, &carol_mgr).unwrap()),
            },
            IntentNonce::from_bytes([0x54; 32]),
            &carol.root,
        )
        .unwrap();
        let carol_bad_profile_gen = UserGenesis::sign(
            IdentityProfileId::from_bytes([0xee; 32]),
            carol.genesis.device.clone(),
            carol.genesis.manager.clone(),
            carol.genesis.recovery_public_key,
            &carol.root,
        )
        .unwrap();

        let bob_c1 = enroll_record(bob, bob.genesis.id(), 0x61);
        let bob_c2 = enroll_record(bob, UserControlId::from_object_id(bob_c1.object_id()), 0x62);

        Self {
            actors,
            server_base,
            client_base,
            carol_b1,
            carol_b2,
            carol_rec,
            carol_bad_profile_gen,
            bob_c1,
            bob_c2,
            unknown_id: UserControlId::from_object_id(ObjectId::from_bytes([0xaa; 32])),
        }
    }

    fn build_client_base(alice: &Actor, bob: &Actor) -> TestRepository {
        struct DummyHost;
        impl RecoveryMaterialHost for DummyHost {
            fn target(&self) -> RecoveryTargetId {
                RecoveryTargetId::from_bytes([0x81; 32])
            }
            fn provision(
                &mut self,
                req: RecoverySetupRequest,
                _: KeyHostInteraction,
                entropy: &mut impl resource_crypto::EntropySource,
            ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
                let card = RecoveryCard::generate(req.operation, req.profile, entropy).unwrap();
                Ok(RecoveryMaterial::from_persisted_card(self.target(), card))
            }
            fn read(
                &mut self,
                _: RecoveryMaterialReceipt,
                _: KeyHostInteraction,
            ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
                Err(RecoveryMaterialError::UnknownMaterial)
            }
        }
        let repo = TestRepository::default();
        let mut s =
            ResourceSession::create(repo.clone(), STORE, store_key(), &mut Entropy(0xc0)).unwrap();
        s.begin_user_setup(
            RecoverySetupRequest {
                target: RecoveryTargetId::from_bytes([0x81; 32]),
                operation: OperationId::from_bytes([0x82; 32]),
                profile: IDENTITY_PROFILE,
            },
            &mut Entropy(0xc1),
        )
        .unwrap();
        let req = s.begin_recovery_material_request().unwrap();
        let mat = req
            .resolve(
                &mut DummyHost,
                KeyHostInteraction::UserInitiated,
                &mut Entropy(0xc2),
            )
            .unwrap();
        let mat = s
            .complete_recovery_material_request(req, Ok(mat), &mut Entropy(0xc3))
            .unwrap();
        let mut host = ResourceHost::from_session(s);
        host.initialize_user_setup(&mat, alice.genesis.device.endpoint, &mut Entropy(0xc4))
            .unwrap();
        host.session_mut()
            .unwrap()
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(bob.genesis.clone()),
                    expected_user: bob.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0xc5),
            )
            .unwrap();
        repo
    }

    fn user(&self, idx: usize) -> UserId {
        match idx {
            1 => self.actors[2].subject.user,
            2 => self.actors[3].subject.user,
            3 => self.actors[4].subject.user,
            4 => self.actors[5].subject.user,
            _ => panic!("unknown user index {idx}"),
        }
    }

    fn server_control_id(&self, u: usize, node: usize) -> UserControlId {
        match (u, node) {
            (1, 1) => self.actors[2].genesis.id(),
            (1, 2) => UserControlId::from_object_id(self.carol_b1.object_id()),
            (1, 4) => self.carol_rec.id(),
            (1, 5) => self.unknown_id,
            (2, 1) => self.actors[3].genesis.id(),
            (3, 1) => self.actors[4].genesis.id(),
            (4, 1) => self.actors[5].genesis.id(),
            _ => panic!("unknown server query ({u}, {node})"),
        }
    }
}

type Service = ResourceSession<AuditedRepository<FaultRepository>>;

enum SessionHolder {
    Plain {
        session: Box<Service>,
        signer_subject: Subject,
        signer_actor_index: usize,
    },
    Hosted(ResourceHost<AuditedRepository<FaultRepository>>),
}

impl SessionHolder {
    fn get(&self) -> &Service {
        match self {
            Self::Plain { session, .. } => session.as_ref(),
            Self::Hosted(host) => host.session().unwrap(),
        }
    }

    fn get_mut(&mut self) -> &mut Service {
        match self {
            Self::Plain { session, .. } => session.as_mut(),
            Self::Hosted(host) => host.session_mut().unwrap(),
        }
    }
}

enum RoundSlot {
    Discovery(resource_service::DomainUserControlDiscovery),
    Round(resource_service::ReplicaUserControlRound),
}

struct Replay {
    scenario: usize,
    holder: SessionHolder,
    audit: Audit,
    fault: Rc<Cell<Option<Fault>>>,
    link: Link,
    view: Option<(ReplicaDomainControlView, bool)>,
    stale_views: Vec<ReplicaDomainControlView>,
    round: Option<RoundSlot>,
    phase: i64,
    requested: Option<(UserControlId, i64)>,
    bob_gen: i64,
    carol_state: i64,
    carol_committed: i64,
    locked: bool,
    storage_uncertain: bool,
    session_live: bool,
    ext_disturbed: bool,
    disturbance: i64,
    result: i64,
    did_read: i64,
}

impl Replay {
    fn new(fixtures: &Fixtures, scenario: usize) -> Self {
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        if scenario == 0 {
            let repo = AuditedRepository {
                inner: FaultRepository {
                    inner: copy_repository(&fixtures.server_base),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            };
            let session =
                ResourceSession::open(repo, STORE, store_key(), &mut Entropy(0xd0)).unwrap();
            let link = connect(
                session.kernel().unwrap(),
                &fixtures.actors[0],
                session.kernel().unwrap(),
                &fixtures.actors[1],
            )
            .0;
            Self {
                scenario,
                holder: SessionHolder::Plain {
                    session: Box::new(session),
                    signer_subject: fixtures.actors[0].subject,
                    signer_actor_index: 0,
                },
                audit,
                fault,
                link,
                view: None,
                stale_views: Vec::new(),
                round: None,
                phase: 0,
                requested: None,
                bob_gen: 0,
                carol_state: 1,
                carol_committed: 0,
                locked: false,
                storage_uncertain: false,
                session_live: true,
                ext_disturbed: false,
                disturbance: 0,
                result: -1,
                did_read: 0,
            }
        } else {
            let repo = AuditedRepository {
                inner: FaultRepository {
                    inner: copy_repository(&fixtures.client_base),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            };
            let mut host = ResourceHost::new(repo, STORE);
            let attempt = host.begin_user_setup_unlock().unwrap();
            let status = host
                .complete_protected_user_setup_unlock(
                    attempt,
                    ProtectedStoreKey::system_software(STORE, store_key()),
                    &mut Entropy(0xd0),
                )
                .unwrap();
            let alice_sub = status.identity.unwrap().subject;
            let peer = &fixtures.actors[1];
            let local_ep = fixtures.actors[0].genesis.device.endpoint;
            let conn = AuthenticatedConnection::new(
                local_ep,
                peer.genesis.device.endpoint,
                resource_types::replication::SessionRole::Initiator,
            );
            let rev = AuthenticatedConnection::new(
                peer.genesis.device.endpoint,
                local_ep,
                resource_types::replication::SessionRole::Responder,
            );
            let a_sess = host
                .with_local_device(|session, caller, alice_dev| {
                    let kernel = session.kernel()?;
                    let rs = kernel.begin_device_session(
                        caller,
                        &conn,
                        PROFILE,
                        peer.subject,
                        &mut Entropy(0xd1),
                    )?;
                    let ps = kernel.begin_device_session(
                        &peer.caller(kernel),
                        &rev,
                        PROFILE,
                        alice_sub,
                        &mut Entropy(0xd2),
                    )?;
                    let rp = rs.hello().clone();
                    let rq = kernel.prove_device_session(rs, ps.hello(), alice_dev)?;
                    let pq = kernel.prove_device_session(ps, &rp, &peer.device)?;
                    let rr = rq.proof().clone();
                    let a = kernel.finish_device_session(rq, pq.proof())?;
                    let _ = kernel.finish_device_session(pq, &rr)?;
                    Ok(a)
                })
                .unwrap();
            Self {
                scenario,
                holder: SessionHolder::Hosted(host),
                audit,
                fault,
                link: (conn, a_sess),
                view: None,
                stale_views: Vec::new(),
                round: None,
                phase: 0,
                requested: None,
                bob_gen: 0,
                carol_state: 0,
                carol_committed: 0,
                locked: false,
                storage_uncertain: false,
                session_live: true,
                ext_disturbed: false,
                disturbance: 0,
                result: -1,
                did_read: 0,
            }
        }
    }

    fn node_id_and_kind(&self, fixtures: &Fixtures, id: UserControlId) -> i64 {
        let carol_b1_id = UserControlId::from_object_id(fixtures.carol_b1.object_id());
        let bob_c1_id = UserControlId::from_object_id(fixtures.bob_c1.object_id());
        let bob_c2_id = UserControlId::from_object_id(fixtures.bob_c2.object_id());
        if id == fixtures.actors[2].genesis.id() {
            1
        } else if id == carol_b1_id {
            2
        } else if id == bob_c1_id {
            3
        } else if id == bob_c2_id {
            4
        } else {
            panic!("unexpected Requested UserControlId: {id:?}")
        }
    }

    fn invalidate_view_if_open(&mut self) {
        if let Some((view, valid)) = self.view.as_mut()
            && *valid
        {
            assert!(
                pin!(view.invalidated())
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
            *valid = false;
        }
    }

    fn check_round_healthy(&self) -> bool {
        let Ok(session) = (match &self.holder {
            SessionHolder::Plain { session, .. } => Ok(session.as_ref()),
            SessionHolder::Hosted(host) => host.session().map_err(|_| ()),
        }) else {
            return false;
        };
        match self.round.as_ref() {
            Some(RoundSlot::Discovery(d)) => session
                .check_domain_user_control_discovery(d, &self.link.1, &self.link.0, DOMAIN)
                .is_ok(),
            Some(RoundSlot::Round(r)) => session
                .check_domain_user_control_round(r, &self.link.1, &self.link.0, DOMAIN)
                .is_ok(),
            None => false,
        }
    }

    fn apply(&mut self, fixtures: &Fixtures, [action, arg1, arg2, arg3]: [i64; 4]) {
        assert_eq!(arg3, 0);
        let reads_before = self.audit.reads.get();
        let commits_before = self.audit.commits.get();
        self.did_read = 0;

        match action {
            // OpenView
            1 => {
                match self.holder.get().open_replica_domain_control(
                    &self.link.1,
                    &self.link.0,
                    DOMAIN,
                ) {
                    Ok(v) => {
                        if let Some((old, valid)) = self.view.take() {
                            assert!(!valid);
                            self.stale_views.push(old);
                        }
                        self.view = Some((v, true));
                        self.result = 1;
                    }
                    Err(_) => {
                        self.result = 0;
                    }
                }
                assert_eq!(self.audit.reads.get(), reads_before);
            }
            // QueryUserHeads(u)
            2 => {
                let u = usize::try_from(arg1).unwrap();
                let user = fixtures.user(u);
                let (view, _) = self.view.as_ref().unwrap();
                match self.holder.get().replica_domain_user_control_response(
                    view,
                    &self.link.0,
                    user,
                    ReplicaDomainUserControlRequest::Heads,
                ) {
                    Ok(ReplicaDomainUserControlResponse::Heads(heads)) => {
                        let expected = match (u, self.carol_state) {
                            (1, 1) => vec![fixtures.actors[2].genesis.id()],
                            (1, 2) => {
                                let a =
                                    UserControlId::from_object_id(fixtures.carol_b1.object_id());
                                let b =
                                    UserControlId::from_object_id(fixtures.carol_b2.object_id());
                                CanonicalSet::new(vec![a, b]).as_slice().to_vec()
                            }
                            (1, 3) => vec![fixtures.carol_rec.id()],
                            (2, _) => vec![fixtures.actors[3].genesis.id()],
                            other => panic!("unexpected Heads success for {other:?}"),
                        };
                        assert_eq!(heads.as_slice(), expected.as_slice());
                        self.result = 1;
                    }
                    Ok(ReplicaDomainUserControlResponse::Unavailable) => {
                        assert!(u == 3 || u == 4);
                        self.result = 2;
                    }
                    Ok(other) => panic!("unexpected non-Heads response: {other:?}"),
                    Err(_) => {
                        self.result = 0;
                    }
                }
                assert_eq!(self.audit.reads.get(), reads_before);
                assert_eq!(self.audit.commits.get(), commits_before);
            }
            // QueryUserOriginal(u, node)
            3 => {
                let u = usize::try_from(arg1).unwrap();
                let node = usize::try_from(arg2).unwrap();
                let user = fixtures.user(u);
                let id = fixtures.server_control_id(u, node);
                let (view, _) = self.view.as_ref().unwrap();
                match self.holder.get().replica_domain_user_control_response(
                    view,
                    &self.link.0,
                    user,
                    ReplicaDomainUserControlRequest::Original(id),
                ) {
                    Ok(ReplicaDomainUserControlResponse::Unavailable) => {
                        self.result = 2;
                        self.did_read = 0;
                    }
                    Ok(resp) => {
                        assert!(
                            resp.matches_request(
                                ReplicaDomainUserControlRequest::Original(id),
                                user
                            )
                        );
                        self.result = 1;
                        self.did_read = 1;
                    }
                    Err(_) => {
                        self.result = 0;
                        self.did_read = 0;
                    }
                }
                assert_eq!(
                    self.audit.reads.get(),
                    reads_before + usize::try_from(self.did_read).unwrap()
                );
            }
            // ForkCarol
            4 => {
                for rec in [&fixtures.carol_b1, &fixtures.carol_b2] {
                    self.holder
                        .get_mut()
                        .apply_control(
                            ControlTransition::ObserveUser(Box::new(rec.clone())),
                            &mut Entropy(0xd3),
                        )
                        .unwrap();
                }
                self.carol_state = 2;
                self.invalidate_view_if_open();
                self.result = 1;
            }
            // RecoverCarol
            5 => {
                self.holder
                    .get_mut()
                    .apply_control(
                        ControlTransition::RecoverUser(Box::new(fixtures.carol_rec.clone())),
                        &mut Entropy(0xd4),
                    )
                    .unwrap();
                self.carol_state = 3;
                self.invalidate_view_if_open();
                self.result = 1;
            }
            // LockServer
            6 => {
                self.holder.get_mut().lock().unwrap();
                self.locked = true;
                self.session_live = false;
                self.disturbance = 1;
                self.invalidate_view_if_open();
                self.result = 1;
            }
            // UnlockServer
            7 => {
                let SessionHolder::Plain {
                    session,
                    signer_subject,
                    signer_actor_index,
                } = &mut self.holder
                else {
                    unreachable!()
                };
                session
                    .unlock(
                        *signer_subject,
                        &fixtures.actors[*signer_actor_index].device,
                    )
                    .unwrap();
                self.locked = false;
                self.result = 1;
            }
            // FaultStorageServer
            8 => {
                self.fault.set(Some(Fault::BeforeCommit));
                let bob_upd =
                    enroll_record(&fixtures.actors[1], fixtures.actors[1].genesis.id(), 0xee);
                assert_eq!(
                    self.holder.get_mut().apply_control(
                        ControlTransition::ObserveUser(Box::new(bob_upd)),
                        &mut Entropy(0xd5),
                    ),
                    Err(IntentError::Repository(RepositoryError::Unavailable))
                );
                self.storage_uncertain = true;
                if let Some((_, valid)) = self.view.as_mut() {
                    *valid = false;
                }
                self.disturbance = 2;
                self.result = 1;
            }
            // RecoverStorageServer
            9 => {
                self.holder.get_mut().recover(&mut Entropy(0xd6)).unwrap();
                self.storage_uncertain = false;
                self.session_live = false;
                self.invalidate_view_if_open();
                self.result = 1;
            }
            // OpenDiscovery(target)
            10 => {
                let target_user = if arg1 == 2 {
                    fixtures.actors[1].subject.user
                } else {
                    fixtures.actors[2].subject.user
                };
                let d = self
                    .holder
                    .get()
                    .begin_domain_user_control_discovery(
                        &self.link.1,
                        &self.link.0,
                        DOMAIN,
                        target_user,
                    )
                    .unwrap();
                self.round = Some(RoundSlot::Discovery(d));
                self.phase = 1;
                self.result = 1;
            }
            // StartRound(seed)
            11 => {
                let seed = if arg1 == 4 {
                    UserControlId::from_object_id(fixtures.bob_c2.object_id())
                } else {
                    UserControlId::from_object_id(fixtures.carol_b1.object_id())
                };
                let RoundSlot::Discovery(discovery) = self.round.take().unwrap() else {
                    panic!("expected discovery");
                };
                match self.holder.get().start_domain_user_control_round(
                    discovery,
                    &self.link.1,
                    &self.link.0,
                    DOMAIN,
                    &CanonicalSet::new(vec![seed]),
                ) {
                    Ok(r) => {
                        self.round = Some(RoundSlot::Round(r));
                        self.phase = 2;
                        self.result = 1;
                    }
                    Err(err) => {
                        assert_eq!(err, IntentError::Rule(RuleError::StaleGeneration));
                        self.phase = 0;
                        self.result = 0;
                    }
                }
            }
            // AdvanceRound
            12 => {
                let Some(RoundSlot::Round(ref mut r)) = self.round else {
                    assert!(self.ext_disturbed || !self.session_live);
                    self.result = 0;
                    return;
                };
                let session = self.holder.get_mut();
                match session.advance_domain_user_control(
                    r,
                    &self.link.1,
                    &self.link.0,
                    DOMAIN,
                    &mut Entropy(0xd7),
                ) {
                    Ok(resource_service::ReplicaUserControlStep::Fetch(id)) => {
                        let node = self.node_id_and_kind(fixtures, id);
                        self.requested = Some((id, node));
                        self.result = 1;
                    }
                    Ok(resource_service::ReplicaUserControlStep::Retained(id)) => {
                        assert_eq!(self.audit.commits.get(), commits_before + 1);
                        if self.scenario == 1 {
                            if id == fixtures.actors[2].genesis.id() {
                                self.carol_state = 1;
                                self.carol_committed = 1;
                            } else {
                                self.carol_state = 2;
                                self.carol_committed = 2;
                            }
                            session
                                .kernel()
                                .unwrap()
                                .check_device_session(&self.link.1, &self.link.0)
                                .unwrap();
                        } else {
                            self.bob_gen += 1;
                        }
                        self.result = 1;
                        self.did_read = 1;
                    }
                    Ok(resource_service::ReplicaUserControlStep::Complete) => {
                        self.phase = 4;
                        self.result = 1;
                    }
                    Err(err) => {
                        assert_eq!(err, IntentError::Rule(RuleError::StaleGeneration));
                        self.result = 0;
                    }
                }
            }
            // SupplyOriginal(node, kind)
            13 => {
                let node = arg1;
                let kind = arg2;
                let Some(RoundSlot::Round(ref mut r)) = self.round else {
                    panic!("expected round");
                };
                let session = self.holder.get();
                let (expected, response) = match (self.scenario, node, kind) {
                    (1, 2, 0) => (
                        UserControlId::from_object_id(fixtures.carol_b1.object_id()),
                        ReplicaDomainUserControlResponse::Control(Box::new(
                            fixtures.carol_b1.clone(),
                        )),
                    ),
                    (1, 2, 1) => (
                        UserControlId::from_object_id(fixtures.carol_b1.object_id()),
                        ReplicaDomainUserControlResponse::Unavailable,
                    ),
                    (1, 1, 2) => (
                        fixtures.actors[2].genesis.id(),
                        ReplicaDomainUserControlResponse::Genesis(Box::new(
                            fixtures.carol_bad_profile_gen.clone(),
                        )),
                    ),
                    (1, 1, 0) | (1, 1, 3) => (
                        fixtures.actors[2].genesis.id(),
                        ReplicaDomainUserControlResponse::Genesis(Box::new(
                            fixtures.actors[2].genesis.clone(),
                        )),
                    ),
                    (2, 4, 0) => (
                        UserControlId::from_object_id(fixtures.bob_c2.object_id()),
                        ReplicaDomainUserControlResponse::Control(Box::new(
                            fixtures.bob_c2.clone(),
                        )),
                    ),
                    (2, 3, 0) => (
                        UserControlId::from_object_id(fixtures.bob_c1.object_id()),
                        ReplicaDomainUserControlResponse::Control(Box::new(
                            fixtures.bob_c1.clone(),
                        )),
                    ),
                    other => panic!("unexpected supply pair {other:?}"),
                };
                match session.supply_domain_user_control(
                    r,
                    &self.link.1,
                    &self.link.0,
                    DOMAIN,
                    expected,
                    response,
                ) {
                    Ok(resource_service::ReplicaUserControlRoundInput::Staged) => {
                        self.requested = None;
                        if (self.scenario == 1 && node == 1) || (self.scenario == 2 && node == 3) {
                            self.phase = 3;
                        }
                        self.result = 1;
                    }
                    Ok(resource_service::ReplicaUserControlRoundInput::Retained) => {
                        assert_eq!((self.scenario, node, kind), (1, 1, 3));
                        self.result = 1;
                    }
                    Ok(resource_service::ReplicaUserControlRoundInput::Unavailable) => {
                        assert_eq!(kind, 1);
                        self.result = 2;
                    }
                    Err(err) => {
                        assert_eq!(err, IntentError::Rule(RuleError::WrongScope));
                        self.result = 0;
                    }
                }
            }
            // TryAnchorReplacement
            14 => {
                let carol = &fixtures.actors[2];
                let alt_gen = UserGenesis::sign(
                    IDENTITY_PROFILE,
                    carol.genesis.device.clone(),
                    carol.genesis.manager.clone(),
                    carol.genesis.recovery_public_key,
                    &carol.root,
                )
                .unwrap();
                let alt_id = alt_gen.id();
                let mut r3 = self
                    .holder
                    .get()
                    .begin_domain_user_control_round(
                        &self.link.1,
                        &self.link.0,
                        DOMAIN,
                        carol.subject.user,
                        &CanonicalSet::new(vec![alt_id]),
                    )
                    .unwrap();
                if let Ok(resource_service::ReplicaUserControlStep::Fetch(id)) =
                    self.holder.get_mut().advance_domain_user_control(
                        &mut r3,
                        &self.link.1,
                        &self.link.0,
                        DOMAIN,
                        &mut NoEntropy,
                    )
                {
                    assert_eq!(id, alt_id);
                    assert_eq!(
                        self.holder.get().supply_domain_user_control(
                            &mut r3,
                            &self.link.1,
                            &self.link.0,
                            DOMAIN,
                            alt_id,
                            ReplicaDomainUserControlResponse::Genesis(Box::new(alt_gen)),
                        ),
                        Err(IntentError::Rule(RuleError::NotAuthorized))
                    );
                }
                self.result = 0;
            }
            // TryOpenIntake
            15 => {
                match self.holder.get().begin_domain_user_control_discovery(
                    &self.link.1,
                    &self.link.0,
                    DOMAIN,
                    fixtures.actors[2].subject.user,
                ) {
                    Ok(_) => self.result = 1,
                    Err(err) => {
                        assert_eq!(err, IntentError::Rule(RuleError::StaleGeneration));
                        self.result = 0;
                    }
                }
            }
            // ExternalBootstrapCarol
            16 => {
                self.holder
                    .get_mut()
                    .apply_control(
                        ControlTransition::InitializeUser {
                            genesis: Box::new(fixtures.actors[2].genesis.clone()),
                            expected_user: fixtures.actors[2].subject.user,
                            expected_profile: IDENTITY_PROFILE,
                        },
                        &mut Entropy(0xd8),
                    )
                    .unwrap();
                self.carol_state = 1;
                self.ext_disturbed = true;
                self.disturbance = 3;
                self.result = 1;
            }
            // CloseSession
            17 => {
                self.link.1.close();
                self.session_live = false;
                self.ext_disturbed = true;
                self.disturbance = 4;
                self.result = 1;
            }
            _ => panic!("unknown action {action}"),
        }
        for stale in &self.stale_views {
            assert!(
                self.holder
                    .get()
                    .replica_domain_user_control_heads(
                        stale,
                        &self.link.0,
                        fixtures.actors[2].subject.user
                    )
                    .is_err()
            );
        }
    }

    fn observation(&self) -> [i64; 11] {
        let view_state = if let Some((_, valid)) = self.view {
            if valid { 1 } else { 2 }
        } else if self.stale_views.is_empty() {
            0
        } else {
            2
        };
        let requested = self.requested.map_or(0, |(_, n)| n);
        let flags = i64::from(self.locked)
            + 2 * i64::from(self.storage_uncertain)
            + 4 * i64::from(self.session_live)
            + 8;
        let round_healthy = self.check_round_healthy();
        [
            view_state,
            self.carol_state,
            self.bob_gen,
            self.phase,
            requested,
            self.carol_committed,
            flags,
            i64::from(round_healthy),
            self.disturbance,
            self.result,
            self.did_read,
        ]
    }
}

#[test]
#[ignore = "requires TLC domain-user-control graph; run the domain-control checker through mise"]
fn replays_tlc_domain_user_control_graph() {
    let path = std::env::var_os("NOOSALT_DOMAIN_USER_CONTROL_TRACES")
        .expect("missing TLC domain-user-control trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let scenario = usize::try_from(trace[0].event[1]).unwrap();
        assert!(scenario < 4);
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(),
                step.observation,
                "domain-user-control observation mismatch at scenario {scenario} step {index} line {} (event {:?})",
                step.line,
                step.event
            );
        }
    });
    assert!(counts.traces > 4 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} domain-user-control transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
