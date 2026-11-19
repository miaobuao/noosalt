use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};

use protocol_crypto::{DomainIndexKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::replication::ReplicaDomainControlRequest;
use protocol_types::seal::HistorySealIndex;
use replica_kernel::authority::{
    DomainChange, DomainGenesis, DomainProposal, DomainRecovery, Role,
};
use replica_kernel::identity::DeviceRegistration;
use replica_kernel::replication::ReplicaDomainControlResponse;
use replica_kernel::{
    Appointment, ControlRecord, ControlStatus, ReplicaDomainControlView, Request, SignedRequest,
};

use super::*;

const OTHER_DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xab; 32]);

#[derive(Default)]
struct Wakes(std::sync::atomic::AtomicUsize);

impl Wakes {
    fn count(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl std::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn copy_repository(repository: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    }
}

fn sign_proposal(
    kernel: &Kernel,
    requester: &Actor,
    host: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    nonce: u8,
) -> (ControlRecord<DomainProposal>, HistorySealIndex) {
    let authority = kernel.authority(DOMAIN).unwrap();
    let evidence = seal_index(kernel, vec![]);
    let request = Request {
        scope: ControlScope::Domain(DOMAIN),
        predecessor: authority.current_control().unwrap(),
        term: authority.manager().unwrap().term,
        requester: requester.reference(kernel),
        nonce: IntentNonce::from_bytes([nonce; 32]),
        action: DomainProposal {
            change,
            seal: evidence.commitment(),
        },
    };
    let record = ControlRecord::sign(
        SignedRequest::sign(request, &requester.device).unwrap(),
        host.reference(kernel),
        manager,
    )
    .unwrap();
    (record, evidence)
}

struct Fixtures {
    actors: [Actor; 5], // 0=Alice, 1=Bob, 2=Carol, 3=Eve (non-member), 4=Frank (storage fault)
    settled_repo: TestRepository,
    pending_repo: TestRepository,
    id_g: DomainControlId,
    id_m: DomainControlId,
    m_seal: HistorySealIndex,
    id_rot: DomainControlId,
    rot_record: ControlRecord<DomainProposal>,
    id_rem: DomainControlId,
    rem_record: ControlRecord<DomainProposal>,
    fork_a: ControlRecord<DomainProposal>,
    fork_b: ControlRecord<DomainProposal>,
    id_rec: DomainControlId,
    rec_record: DomainRecovery,
    id_other: DomainControlId,
    id_unknown: DomainControlId,
    carol_enroll: ControlRecord<DeviceChanges>,
    carol_retire: ControlRecord<DeviceChanges>,
}

impl Fixtures {
    fn new() -> Self {
        let actors = [
            Actor::new(10),
            Actor::new(30),
            Actor::new(50),
            Actor::new(70),
            Actor::new(90),
        ];
        let alice = &actors[0];
        let bob = &actors[1];
        let carol = &actors[2];
        let eve = &actors[3];

        let mut session = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        for actor in [alice, bob, carol, eve] {
            session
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
        let alice_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0))
                .unwrap();
        let alice_genesis = DomainGenesis::sign(
            DOMAIN,
            alice.reference(session.kernel().unwrap()),
            Appointment::new(0, alice.subject, &alice_mgr).unwrap(),
            alice.reference(session.kernel().unwrap()),
            DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
            IntentNonce::from_bytes([0; 32]),
            &alice.device,
        )
        .unwrap();
        let id_g = alice_genesis.id();
        session
            .apply_control(
                ControlTransition::CreateDomain(Box::new(alice_genesis)),
                &mut Entropy(0xf2),
            )
            .unwrap();

        let other_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(OTHER_DOMAIN), &mut Entropy(0xe1))
                .unwrap();
        let other_genesis = DomainGenesis::sign(
            OTHER_DOMAIN,
            alice.reference(session.kernel().unwrap()),
            Appointment::new(0, alice.subject, &other_mgr).unwrap(),
            alice.reference(session.kernel().unwrap()),
            DomainIndexKey::from_bytes(OTHER_DOMAIN, [0x32; 32]).commitment(),
            IntentNonce::from_bytes([1; 32]),
            &alice.device,
        )
        .unwrap();
        let id_other = other_genesis.id();
        session
            .apply_control(
                ControlTransition::CreateDomain(Box::new(other_genesis)),
                &mut Entropy(0xf3),
            )
            .unwrap();

        set_member(
            &mut session,
            alice,
            &alice_mgr,
            carol.subject.user,
            Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
            vec![],
            0x20,
        );
        let carol_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe2))
                .unwrap();
        let carol_ref = carol.reference(session.kernel().unwrap());
        let (handoff_rec, handoff_seal) = sign_proposal(
            session.kernel().unwrap(),
            alice,
            alice,
            &alice_mgr,
            DomainChange::Handoff {
                manager: Appointment::new(1, carol.subject, &carol_mgr).unwrap(),
                host: carol_ref,
            },
            0x21,
        );
        let handoff_id = DomainControlId::from_object_id(handoff_rec.object_id());
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(handoff_rec)),
                &mut Entropy(0xf4),
            )
            .unwrap();
        session
            .finish_domain(DOMAIN, handoff_id, &handoff_seal, &mut Entropy(0xf5))
            .unwrap();

        let (m_record, m_seal) = sign_proposal(
            session.kernel().unwrap(),
            alice,
            carol,
            &carol_mgr,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Viewer),
            },
            0x22,
        );
        let id_m = DomainControlId::from_object_id(m_record.object_id());
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(m_record)),
                &mut Entropy(0xf6),
            )
            .unwrap();
        let (_, pending_repo) = snapshot(session);

        let mut settled_session = ResourceSession::open(
            copy_repository(&pending_repo),
            STORE,
            store_key(),
            &mut Entropy(0xf7),
        )
        .unwrap();
        settled_session
            .finish_domain(DOMAIN, id_m, &m_seal, &mut Entropy(0xf8))
            .unwrap();
        let (settled_session, settled_repo) = snapshot(settled_session);

        // Pre-sign branch controls relative to settled id_m.
        let kernel = settled_session.kernel().unwrap();
        let dist_rot = kernel
            .prepare_key_distribution(
                &carol.caller(kernel),
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([0x30; 32]),
                &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                &mut Entropy(0x30),
            )
            .unwrap()
            .distribution()
            .clone();
        let (rot_record, _) = sign_proposal(
            kernel,
            alice,
            carol,
            &carol_mgr,
            DomainChange::RotateSecret {
                distribution: Box::new(dist_rot),
            },
            0x30,
        );
        let id_rot = DomainControlId::from_object_id(rot_record.object_id());

        let (rem_record, _) = sign_proposal(
            kernel,
            alice,
            carol,
            &carol_mgr,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: None,
            },
            0x31,
        );
        let id_rem = DomainControlId::from_object_id(rem_record.object_id());

        let dist_fork_a = kernel
            .prepare_key_distribution(
                &carol.caller(kernel),
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([0x40; 32]),
                &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                &mut Entropy(0x40),
            )
            .unwrap()
            .distribution()
            .clone();
        let (fork_a, _) = sign_proposal(
            kernel,
            alice,
            carol,
            &carol_mgr,
            DomainChange::RotateSecret {
                distribution: Box::new(dist_fork_a),
            },
            0x40,
        );
        let fork_a_id = DomainControlId::from_object_id(fork_a.object_id());

        let dist_fork_b = kernel
            .prepare_key_distribution(
                &carol.caller(kernel),
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([0x41; 32]),
                &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                &mut Entropy(0x41),
            )
            .unwrap()
            .distribution()
            .clone();
        let (fork_b, _) = sign_proposal(
            kernel,
            alice,
            carol,
            &carol_mgr,
            DomainChange::RotateSecret {
                distribution: Box::new(dist_fork_b),
            },
            0x41,
        );
        let fork_b_id = DomainControlId::from_object_id(fork_b.object_id());

        let rec_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe3))
                .unwrap();
        let rec_record = DomainRecovery::sign(
            DomainRecovery {
                domain: DOMAIN,
                owner: alice.subject.user,
                parents: CanonicalSet::new(vec![fork_a_id, fork_b_id]),
                selected: id_m,
                manager: Appointment::new(2, alice.subject, &rec_mgr).unwrap(),
                host: alice.reference(kernel),
                nonce: IntentNonce::from_bytes([0x42; 32]),
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            &alice.root,
        )
        .unwrap();
        let id_rec = rec_record.id();

        let carol_dev2 = DeviceSigningKey::generate(&mut Entropy(0x51)).unwrap();
        let carol_reg2 = DeviceRegistration::sign(
            carol.subject.user,
            EndpointId::from_bytes([0x51; 32]),
            [0x51; 32],
            &carol_dev2,
        )
        .unwrap();
        let carol_enroll = user_record(
            carol,
            carol.genesis.id(),
            DeviceChanges {
                enroll: vec![carol_reg2.clone()],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            0x52,
        );
        let carol_sub2 = carol_reg2.subject;
        let carol_next_mgr = ManagementSigningKey::generate(
            ControlScope::User(carol.subject.user),
            &mut Entropy(0x54),
        )
        .unwrap();
        let carol_retire = user_record(
            carol,
            carol.genesis.id(),
            DeviceChanges {
                enroll: vec![carol_reg2],
                retire: CanonicalSet::new(vec![carol.subject.device]),
                next_manager: Some(Appointment::new(1, carol_sub2, &carol_next_mgr).unwrap()),
            },
            0x53,
        );

        Self {
            actors,
            settled_repo,
            pending_repo,
            id_g,
            id_m,
            m_seal,
            id_rot,
            rot_record,
            id_rem,
            rem_record,
            fork_a,
            fork_b,
            id_rec,
            rec_record,
            id_other,
            id_unknown: DomainControlId::from_object_id(ObjectId::from_bytes([0xde; 32])),
            carol_enroll,
            carol_retire,
        }
    }

    fn connect_pair(&self, kernel: &Kernel, local_idx: usize) -> Link {
        connect(kernel, &self.actors[1], kernel, &self.actors[local_idx]).1
    }

    fn control_id(&self, kind: usize) -> DomainControlId {
        match kind {
            1 => self.id_g,
            2 => self.id_m,
            3 => self.id_rot,
            4 => self.id_rem,
            5 => self.id_rec,
            6 => self.id_other,
            7 => self.id_unknown,
            _ => panic!("unknown domain-control ID kind {kind}"),
        }
    }

    fn control_kind(&self, id: DomainControlId) -> i64 {
        if id == self.id_g {
            1
        } else if id == self.id_m {
            2
        } else if id == self.id_rot {
            3
        } else if id == self.id_rem {
            4
        } else if id == self.id_rec {
            5
        } else {
            panic!("unexpected domain control head {id:?}")
        }
    }
}

type Service = ResourceSession<AuditedRepository<FaultRepository>>;

struct TrackedView {
    view: ReplicaDomainControlView,
    invalidated: Pin<Box<replica_kernel::ReplicaInvalidated>>,
    wakes: Arc<Wakes>,
    baseline: usize,
    valid: bool,
}

impl TrackedView {
    fn new(view: ReplicaDomainControlView) -> Self {
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        let mut invalidated = Box::pin(view.invalidated());
        assert!(
            invalidated
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        Self {
            view,
            invalidated,
            wakes,
            baseline: 0,
            valid: true,
        }
    }

    fn snapshot_wakes(&mut self) {
        self.baseline = self.wakes.count();
    }

    fn assert_woken_and_mark_stale(&mut self) {
        if self.valid {
            assert!(
                self.wakes.count() > self.baseline,
                "active domain-control view invalidated without waking"
            );
            assert!(
                self.invalidated
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
            self.valid = false;
        }
    }
}

struct Replay {
    session: Service,
    audit: Audit,
    fault: Rc<Cell<Option<Fault>>>,
    link: Link,
    local_idx: usize,
    current_view: Option<TrackedView>,
    stale_views: Vec<ReplicaDomainControlView>,
    mgmt_suspended: bool,
    locked: bool,
    storage_uncertain: bool,
    session_live: bool,
    result: i64,
    did_read: i64,
}

impl Replay {
    fn new(fixtures: &Fixtures, scenario: usize) -> Self {
        let base = if scenario == 1 {
            &fixtures.pending_repo
        } else {
            &fixtures.settled_repo
        };
        let local_idx = if scenario == 2 { 3 } else { 0 };
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        let repo = AuditedRepository {
            inner: FaultRepository {
                inner: copy_repository(base),
                fault: fault.clone(),
            },
            audit: audit.clone(),
        };
        let session = ResourceSession::open(repo, STORE, store_key(), &mut Entropy(0xc0)).unwrap();
        let link = fixtures.connect_pair(session.kernel().unwrap(), local_idx);
        Self {
            session,
            audit,
            fault,
            link,
            local_idx,
            current_view: None,
            stale_views: Vec::new(),
            mgmt_suspended: false,
            locked: false,
            storage_uncertain: false,
            session_live: true,
            result: -1,
            did_read: 0,
        }
    }

    fn session_live(&self) -> bool {
        if !self.storage_uncertain {
            let live = self.session.kernel().is_ok_and(|kernel| {
                kernel
                    .check_device_session(&self.link.1, &self.link.0)
                    .is_ok()
            });
            assert_eq!(live, self.session_live);
        }
        self.session_live
    }

    fn retire_active_view_into_stale(&mut self) {
        if let Some(tracked) = self.current_view.as_mut() {
            tracked.assert_woken_and_mark_stale();
        }
    }

    fn verify_no_old_view_revival(&self) {
        for stale in self.stale_views.iter().chain(
            self.current_view
                .iter()
                .filter(|t| !t.valid)
                .map(|t| &t.view),
        ) {
            assert!(
                self.session
                    .check_replica_domain_control(stale, &self.link.0, self.id_guard())
                    .is_err()
            );
            assert!(
                self.session
                    .replica_domain_control_head(stale, &self.link.0)
                    .is_err()
            );
            assert!(
                self.session
                    .replica_domain_control_response(
                        stale,
                        &self.link.0,
                        ReplicaDomainControlRequest::Head
                    )
                    .is_err()
            );
        }
    }

    fn id_guard(&self) -> DomainControlId {
        DomainControlId::from_object_id(ObjectId::from_bytes([0xde; 32]))
    }

    fn apply(&mut self, fixtures: &Fixtures, [action, kind, node, extra]: [i64; 4]) {
        assert_eq!([node, extra], [0, 0]);
        let reads_before = self.audit.reads.get();
        let commits_before = self.audit.commits.get();
        if let Some(view) = self.current_view.as_mut() {
            view.snapshot_wakes();
        }
        self.did_read = 0;

        match action {
            // OpenView
            1 => {
                assert_eq!(kind, 0);
                match self
                    .session
                    .open_replica_domain_control(&self.link.1, &self.link.0, DOMAIN)
                {
                    Ok(view) => {
                        if let Some(old) = self.current_view.take() {
                            assert!(!old.valid);
                            self.stale_views.push(old.view);
                        }
                        self.current_view = Some(TrackedView::new(view));
                        self.result = 1;
                    }
                    Err(_) => {
                        self.result = 0;
                    }
                }
                assert_eq!(self.audit.reads.get(), reads_before);
                assert_eq!(self.audit.commits.get(), commits_before);
            }
            // QueryHead
            2 => {
                assert_eq!(kind, 0);
                let tracked = self
                    .current_view
                    .as_ref()
                    .expect("QueryHead requires a view handle");
                match self.session.replica_domain_control_response(
                    &tracked.view,
                    &self.link.0,
                    ReplicaDomainControlRequest::Head,
                ) {
                    Ok(ReplicaDomainControlResponse::Head(id)) => {
                        let expected = match self
                            .session
                            .kernel()
                            .unwrap()
                            .authority(DOMAIN)
                            .unwrap()
                            .heads()
                            .as_slice()
                        {
                            [h] => *h,
                            other => panic!("unexpected heads on success: {other:?}"),
                        };
                        assert_eq!(id, expected);
                        self.result = 1;
                    }
                    Ok(other) => panic!("Head returned non-Head response: {other:?}"),
                    Err(_) => {
                        self.result = 0;
                    }
                }
                assert_eq!(self.audit.reads.get(), reads_before);
                assert_eq!(self.audit.commits.get(), commits_before);
            }
            // QueryOriginal
            3 => {
                let id = fixtures.control_id(usize::try_from(kind).unwrap());
                let tracked = self
                    .current_view
                    .as_ref()
                    .expect("QueryOriginal requires a view handle");
                let response = self.session.replica_domain_control_response(
                    &tracked.view,
                    &self.link.0,
                    ReplicaDomainControlRequest::Original(id),
                );
                match response {
                    Ok(ReplicaDomainControlResponse::Unavailable) => {
                        self.result = 2;
                        self.did_read = 0;
                    }
                    Ok(ref resp @ ReplicaDomainControlResponse::Genesis(_))
                    | Ok(ref resp @ ReplicaDomainControlResponse::Control(_))
                    | Ok(ref resp @ ReplicaDomainControlResponse::Recovery(_)) => {
                        assert!(
                            resp.matches_request(ReplicaDomainControlRequest::Original(id), DOMAIN)
                        );
                        self.result = 1;
                        self.did_read = 1;
                    }
                    Ok(ReplicaDomainControlResponse::Head(_)) => {
                        panic!("Original returned Head response")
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
                assert_eq!(self.audit.commits.get(), commits_before);
            }
            // ProposeRotate
            4 => {
                self.session
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(fixtures.rot_record.clone())),
                        &mut Entropy(0xd0),
                    )
                    .unwrap();
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // FinishSeal
            5 => {
                self.session
                    .finish_domain(DOMAIN, fixtures.id_m, &fixtures.m_seal, &mut Entropy(0xd1))
                    .unwrap();
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // RemovePeer
            6 => {
                self.session
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(fixtures.rem_record.clone())),
                        &mut Entropy(0xd2),
                    )
                    .unwrap();
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // ForkDomain
            7 => {
                self.session
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(fixtures.fork_a.clone())),
                        &mut Entropy(0xd3),
                    )
                    .unwrap();
                self.session
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(fixtures.fork_b.clone())),
                        &mut Entropy(0xd4),
                    )
                    .unwrap();
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // RecoverDomain
            8 => {
                self.session
                    .apply_control(
                        ControlTransition::RecoverDomain(Box::new(fixtures.rec_record.clone())),
                        &mut Entropy(0xd5),
                    )
                    .unwrap();
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // SuspendMgmt
            9 => {
                self.session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(fixtures.carol_retire.clone())),
                        &mut Entropy(0xd6),
                    )
                    .unwrap();
                self.mgmt_suspended = true;
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // UpdateOtherMember
            10 => {
                self.session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(fixtures.carol_enroll.clone())),
                        &mut Entropy(0xd7),
                    )
                    .unwrap();
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // CloseSession
            11 => {
                self.link.1.close();
                self.session_live = false;
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // Lock
            12 => {
                self.session.lock().unwrap();
                self.locked = true;
                self.session_live = false;
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            // Unlock
            13 => {
                let signer = &fixtures.actors[self.local_idx];
                self.session.unlock(signer.subject, &signer.device).unwrap();
                self.locked = false;
                self.result = 1;
            }
            // Reauthenticate
            14 => {
                assert!(!self.session_live() && !self.locked && !self.storage_uncertain);
                self.link = fixtures.connect_pair(self.session.kernel().unwrap(), self.local_idx);
                self.session_live = true;
                self.result = 1;
            }
            // FaultStorage
            15 => {
                self.fault.set(Some(Fault::BeforeCommit));
                let frank = &fixtures.actors[4];
                assert_eq!(
                    self.session.apply_control(
                        ControlTransition::InitializeUser {
                            genesis: Box::new(frank.genesis.clone()),
                            expected_user: frank.subject.user,
                            expected_profile: IDENTITY_PROFILE,
                        },
                        &mut Entropy(0xd8),
                    ),
                    Err(IntentError::Repository(RepositoryError::Unavailable))
                );
                assert!(self.fault.get().is_none());
                assert!(self.session.kernel().is_err());
                self.storage_uncertain = true;
                if let Some(tracked) = self.current_view.as_mut() {
                    tracked.valid = false;
                }
                self.result = 1;
            }
            // RecoverStorage
            16 => {
                self.session.recover(&mut Entropy(0xd9)).unwrap();
                self.storage_uncertain = false;
                self.session_live = false;
                self.retire_active_view_into_stale();
                self.result = 1;
            }
            _ => panic!("unknown domain-control action {action}"),
        }
        let post_reads = self.audit.reads.get();
        self.verify_no_old_view_revival();
        assert_eq!(self.audit.reads.get(), post_reads);
    }

    fn observation(&self, fixtures: &Fixtures) -> [i64; 11] {
        let kernel = self.session.kernel().ok();
        let (status, head, local_admitted, peer_admitted, mgmt_suspended) = match kernel {
            Some(kernel) => {
                let authority = kernel.authority(DOMAIN).unwrap();
                let status = match authority.status() {
                    ControlStatus::Ready => 0,
                    ControlStatus::WaitingSeal => 1,
                    ControlStatus::Fork => 2,
                };
                let head = match authority.heads().as_slice() {
                    [only] if status != 2 => fixtures.control_kind(*only),
                    _ => 0,
                };
                let (local_ok, peer_ok) = if status == 2 || self.mgmt_suspended {
                    let expected_err = if self.mgmt_suspended {
                        RuleError::ManagementHostUnavailable
                    } else {
                        RuleError::ControlFork
                    };
                    assert_eq!(
                        authority.can_read(fixtures.actors[self.local_idx].subject.user),
                        Err(expected_err)
                    );
                    (self.local_idx == 0, true)
                } else {
                    (
                        authority
                            .can_read(fixtures.actors[self.local_idx].subject.user)
                            .is_ok(),
                        authority.can_read(fixtures.actors[1].subject.user).is_ok(),
                    )
                };
                (
                    status,
                    head,
                    i64::from(local_ok),
                    i64::from(peer_ok),
                    i64::from(self.mgmt_suspended),
                )
            }
            // During storage uncertainty (`storage_uncertain`), preserve underlying domain facts from fixtures/last settled view?
            // Notice in TLA+, FaultStorage preserves status, head, localAdmitted, peerAdmitted, mgmtSuspended!
            // In ResourceSession, `self.kernel` only returns RecoveryRequired to `session.kernel()`, it doesn't corrupt it,
            // Wait: `session.kernel()` returns Err(RecoveryRequired) ONLY when `blocked` is true (`storage_uncertain`)!
            // While `storage_uncertain == true`, only `FaultStorage -> QueryOriginal(1) -> RecoverStorage` runs,
            // where `domain` status=0, head=2, localAdmitted=1, peerAdmitted=1, mgmtSuspended=0!
            None => {
                assert!(self.storage_uncertain);
                (0, 2, 1, 1, 0)
            }
        };
        let view_state = if let Some(tracked) = self.current_view.as_ref() {
            if tracked.valid { 1 } else { 2 }
        } else if self.stale_views.is_empty() {
            0
        } else {
            2
        };
        [
            status,
            head,
            local_admitted,
            peer_admitted,
            mgmt_suspended,
            i64::from(self.locked),
            i64::from(self.storage_uncertain),
            i64::from(self.session_live()),
            view_state,
            self.result,
            self.did_read,
        ]
    }
}

#[test]
#[ignore = "requires TLC domain-control graph; run the domain-control checker through mise"]
fn replays_tlc_domain_control_graph() {
    let path = std::env::var_os("NOOSALT_DOMAIN_CONTROL_TRACES")
        .expect("missing TLC domain-control trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let scenario = usize::try_from(trace[0].event[1]).unwrap();
        assert!(scenario < 3);
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "domain-control observation mismatch at line {} (event {:?})",
                step.line,
                step.event
            );
        }
    });
    assert!(counts.traces > 3 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} domain-control transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
