use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::task::{Context, Waker};

use peer_workflows::{
    IntentError, RecoverySetupRequest, RecoveryUserControlDiscovery, ReplicaUserControlRound,
    ReplicaUserControlRoundInput, ReplicaUserControlStep,
};
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, ManagementSigningKey, RecoveryMaterialBinding,
    RecoveryMaterialCheck, VerifiedRecoveryMaterial,
};
use protocol_types::control::ControlScope;
use protocol_types::recovery::RecoveryPublicKey;
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserGenesis, UserRecovery};
use replica_kernel::replication::{RecoveryUserControlResponse, ReplicaUserControlResponse};
use replica_kernel::repository::RepositoryError;
use replica_kernel::{Appointment, ControlRecord, ControlTransition, RuleError, Subject};

use super::*;

fn copy_repository(repository: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    }
}

struct NodeSet {
    ids: [UserControlId; 4],
    device_replies: [ReplicaUserControlResponse; 4],
    recovery_replies: [RecoveryUserControlResponse; 4],
}

struct Fixtures {
    actors: [Actor; 2],
    bob_material: VerifiedRecoveryMaterial,
    source: Session,
    base_device: TestRepository,
    base_empty: TestRepository,
    device_chain: NodeSet,
    recovery_diamond: NodeSet,
    bootstrap_bad_key: (UserControlId, RecoveryUserControlResponse),
    bad_precheck: (UserControlId, ReplicaUserControlResponse),
    bad_mgmt: (UserControlId, ReplicaUserControlResponse),
    replacement_genesis: (UserControlId, ReplicaUserControlResponse),
    wrong_recovery_head: UserControlId,
}

impl Fixtures {
    fn new() -> Self {
        let actors = [Actor::new(10), Actor::new(30)];
        let alice = &actors[0];
        let bob = &actors[1];

        let binding = RecoveryMaterialBinding {
            user: bob.subject.user,
            profile: IDENTITY_PROFILE,
            public_key: bob.root.recovery_public_key(),
        };
        let check = RecoveryMaterialCheck::new(binding, &mut Entropy(0x50)).unwrap();
        let bob_material = bob.root.verify_recovery_material(&check).unwrap();

        let empty_session = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0x51),
        )
        .unwrap();
        let (empty_session, base_empty) = snapshot(empty_session);
        drop(empty_session);

        let mut device_session = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0x52),
        )
        .unwrap();
        for actor in &actors {
            device_session
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(actor.genesis.clone()),
                        expected_user: actor.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x53),
                )
                .unwrap();
        }
        let (source, base_device) = snapshot(device_session);

        let reg = |seed: u8| {
            let key = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
            DeviceChanges {
                enroll: vec![
                    DeviceRegistration::sign(
                        bob.subject.user,
                        EndpointId::from_bytes([seed; 32]),
                        [seed; 32],
                        &key,
                    )
                    .unwrap(),
                ],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            }
        };

        let c1 = user_record(bob, bob.genesis.id(), reg(0x60), 0x61);
        let c1_id = UserControlId::from_object_id(c1.object_id());
        let c2 = user_record(bob, c1_id, reg(0x62), 0x63);
        let c2_id = UserControlId::from_object_id(c2.object_id());
        let c3_unused = user_record(bob, bob.genesis.id(), reg(0x64), 0x65);
        let c3_unused_id = UserControlId::from_object_id(c3_unused.object_id());

        let device_chain = NodeSet {
            ids: [bob.genesis.id(), c1_id, c2_id, c3_unused_id],
            device_replies: [
                ReplicaUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
                ReplicaUserControlResponse::Control(Box::new(c1.clone())),
                ReplicaUserControlResponse::Control(Box::new(c2)),
                ReplicaUserControlResponse::Control(Box::new(c3_unused)),
            ],
            recovery_replies: [
                RecoveryUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
                RecoveryUserControlResponse::Control(Box::new(c1.clone())),
                RecoveryUserControlResponse::Control(Box::new(c1.clone())),
                RecoveryUserControlResponse::Control(Box::new(c1.clone())),
            ],
        };

        let b1 = user_record(bob, bob.genesis.id(), reg(0x66), 0x67);
        let b1_id = UserControlId::from_object_id(b1.object_id());
        let b2 = user_record(bob, bob.genesis.id(), reg(0x68), 0x69);
        let b2_id = UserControlId::from_object_id(b2.object_id());
        let merge_key = DeviceSigningKey::generate(&mut Entropy(0x6a)).unwrap();
        let merge_mgr = ManagementSigningKey::generate(
            ControlScope::User(bob.subject.user),
            &mut Entropy(0x6b),
        )
        .unwrap();
        let merge_subject = Subject {
            user: bob.subject.user,
            device: merge_key.device_id(),
        };
        let rec = UserRecovery::sign(
            CanonicalSet::new(vec![b1_id, b2_id]),
            b1_id,
            DeviceChanges {
                enroll: vec![
                    DeviceRegistration::sign(
                        bob.subject.user,
                        EndpointId::from_bytes([0x6c; 32]),
                        [0x6d; 32],
                        &merge_key,
                    )
                    .unwrap(),
                ],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, merge_subject, &merge_mgr).unwrap()),
            },
            IntentNonce::from_bytes([0x6e; 32]),
            &bob.root,
        )
        .unwrap();
        let rec_id = rec.id();

        let (first_id, first_rec, second_id, second_rec) = if b1_id < b2_id {
            (b1_id, b1, b2_id, b2)
        } else {
            (b2_id, b2, b1_id, b1)
        };
        let recovery_diamond = NodeSet {
            ids: [bob.genesis.id(), first_id, second_id, rec_id],
            device_replies: [
                ReplicaUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
                ReplicaUserControlResponse::Control(Box::new(first_rec.clone())),
                ReplicaUserControlResponse::Control(Box::new(second_rec.clone())),
                ReplicaUserControlResponse::Recovery(Box::new(rec.clone())),
            ],
            recovery_replies: [
                RecoveryUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
                RecoveryUserControlResponse::Control(Box::new(first_rec)),
                RecoveryUserControlResponse::Control(Box::new(second_rec)),
                RecoveryUserControlResponse::Recovery(Box::new(rec)),
            ],
        };

        let bad_key_gen_dev = DeviceSigningKey::generate(&mut Entropy(0x70)).unwrap();
        let bad_key_gen_mgr = ManagementSigningKey::generate(
            ControlScope::User(bob.subject.user),
            &mut Entropy(0x71),
        )
        .unwrap();
        let bad_key_subject = Subject {
            user: bob.subject.user,
            device: bad_key_gen_dev.device_id(),
        };
        let wrong_key_genesis = UserGenesis::sign(
            IDENTITY_PROFILE,
            DeviceRegistration::sign(
                bob.subject.user,
                EndpointId::from_bytes([0x72; 32]),
                [0x73; 32],
                &bad_key_gen_dev,
            )
            .unwrap(),
            Appointment::new(0, bad_key_subject, &bad_key_gen_mgr).unwrap(),
            RecoveryPublicKey::from_bytes([0xee; 32]),
            &bob.root,
        )
        .unwrap();
        let bootstrap_bad_key = (
            wrong_key_genesis.id(),
            RecoveryUserControlResponse::Genesis(Box::new(wrong_key_genesis)),
        );

        let mut bad_precheck_rec: ControlRecord<DeviceChanges> = c1.clone();
        bad_precheck_rec.request.signature = Ed25519Signature::from_bytes([0; 64]);
        let bad_precheck = (
            UserControlId::from_object_id(bad_precheck_rec.object_id()),
            ReplicaUserControlResponse::Control(Box::new(bad_precheck_rec)),
        );

        let mut bad_mgmt_rec = c1;
        bad_mgmt_rec.signature = Ed25519Signature::from_bytes([0; 64]);
        let bad_mgmt = (
            UserControlId::from_object_id(bad_mgmt_rec.object_id()),
            ReplicaUserControlResponse::Control(Box::new(bad_mgmt_rec)),
        );

        let alt_dev = DeviceSigningKey::generate(&mut Entropy(0x74)).unwrap();
        let alt_mgr = ManagementSigningKey::generate(
            ControlScope::User(bob.subject.user),
            &mut Entropy(0x75),
        )
        .unwrap();
        let alt_subject = Subject {
            user: bob.subject.user,
            device: alt_dev.device_id(),
        };
        let alt_genesis = UserGenesis::sign(
            IDENTITY_PROFILE,
            DeviceRegistration::sign(
                bob.subject.user,
                EndpointId::from_bytes([0x76; 32]),
                [0x77; 32],
                &alt_dev,
            )
            .unwrap(),
            Appointment::new(0, alt_subject, &alt_mgr).unwrap(),
            bob.root.recovery_public_key(),
            &bob.root,
        )
        .unwrap();
        let replacement_genesis = (
            alt_genesis.id(),
            ReplicaUserControlResponse::Genesis(Box::new(alt_genesis)),
        );
        let wrong_recovery_head = UserControlId::from_object_id(alice.genesis.id().object_id());

        Self {
            actors,
            bob_material,
            source,
            base_device,
            base_empty,
            device_chain,
            recovery_diamond,
            bootstrap_bad_key,
            bad_precheck,
            bad_mgmt,
            replacement_genesis,
            wrong_recovery_head,
        }
    }

    fn connect(&self, receiver: &ResourceSession<impl Repository>) -> Link {
        connect(
            self.source.kernel().unwrap(),
            &self.actors[0],
            receiver.kernel().unwrap(),
            &self.actors[1],
        )
        .1
    }

    fn recovery_link() -> AuthenticatedConnection {
        AuthenticatedConnection::new(
            EndpointId::from_bytes([0xb1; 32]),
            EndpointId::from_bytes([0xa1; 32]),
            SessionRole::Initiator,
        )
    }

    fn durable_mask(&self, repository: &TestRepository, scenario: usize) -> i64 {
        let cold = ResourceSession::open(
            copy_repository(repository),
            STORE,
            store_key(),
            &mut Entropy(0xf5),
        )
        .unwrap();
        let Ok(identity) = cold.kernel().unwrap().identity(self.actors[1].subject.user) else {
            return 0;
        };
        let nodes = if scenario == 1 {
            &self.recovery_diamond.ids
        } else {
            &self.device_chain.ids
        };
        let mut mask = 0;
        for (bit, id) in nodes.iter().enumerate() {
            if identity.has_control(*id) {
                mask |= 1_i64 << bit;
            }
        }
        mask
    }
}

type Receiver = ResourceSession<AuditedRepository<FaultRepository>>;

struct Replay {
    receiver: Receiver,
    repository: TestRepository,
    audit: Audit,
    fault: Rc<Cell<Option<Fault>>>,
    device_link: Option<Link>,
    recovery_link: AuthenticatedConnection,
    discovery: Option<RecoveryUserControlDiscovery>,
    round: Option<ReplicaUserControlRound>,
    scenario: usize,
    recovery_mode: bool,
    target_kind: usize,
    pending: i64,
    blocked: bool,
    locked: bool,
    disturbed: bool,
    user_setup: bool,
    done: bool,
    requested: Option<UserControlId>,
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
        let recovery_mode = matches!(scenario, 1 | 4);
        let repository = copy_repository(if recovery_mode {
            &fixtures.base_empty
        } else {
            &fixtures.base_device
        });
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        let receiver = Self::open(&repository, &audit, &fault, 0xf3);
        let recovery_link = Fixtures::recovery_link();
        let (device_link, discovery, round) = if recovery_mode {
            let discovery = receiver
                .begin_recovery_user_control_discovery(&fixtures.bob_material, &recovery_link)
                .unwrap();
            (None, Some(discovery), None)
        } else if scenario == 5 {
            let link = fixtures.connect(&receiver);
            (Some(link), None, None)
        } else {
            let link = fixtures.connect(&receiver);
            let round = receiver
                .begin_replica_user_control_round(
                    &link.1,
                    &link.0,
                    &CanonicalSet::new(vec![fixtures.device_chain.ids[2]]),
                )
                .unwrap();
            (Some(link), None, Some(round))
        };
        audit.reads.set(0);
        audit.commits.set(0);
        Self {
            receiver,
            repository,
            audit,
            fault,
            device_link,
            recovery_link,
            discovery,
            round,
            scenario,
            recovery_mode,
            target_kind: 0,
            pending: -1,
            blocked: false,
            locked: false,
            disturbed: false,
            user_setup: false,
            done: false,
            requested: None,
            result: -1,
        }
    }

    fn live(&self) -> bool {
        let Some(link) = &self.device_link else {
            return false;
        };
        self.receiver
            .kernel()
            .is_ok_and(|kernel| kernel.check_device_session(&link.1, &link.0).is_ok())
    }

    fn round_live(&self) -> bool {
        if self.blocked {
            return true;
        }
        if let Some(round) = &self.round {
            return if self.recovery_mode {
                self.receiver
                    .check_recovery_user_control_round(round, &self.recovery_link)
                    .is_ok()
            } else {
                let link = self.device_link.as_ref().unwrap();
                self.receiver
                    .check_replica_user_control_round(round, &link.1, &link.0)
                    .is_ok()
            };
        }
        if let Some(discovery) = &self.discovery {
            if self.locked {
                return false;
            }
            let mut inv = Box::pin(discovery.invalidated());
            return Future::poll(inv.as_mut(), &mut Context::from_waker(Waker::noop()))
                .is_pending();
        }
        if self.recovery_mode {
            !self.locked && self.user_setup
        } else {
            self.live()
        }
    }

    fn node_of(&self, fixtures: &Fixtures, id: UserControlId) -> i64 {
        if self.scenario == 4 && self.target_kind == 1 && id == fixtures.bootstrap_bad_key.0 {
            return 0;
        }
        if self.scenario == 5 {
            let expected = match self.target_kind {
                0 => fixtures.bad_precheck.0,
                1 => fixtures.bad_mgmt.0,
                2 => fixtures.replacement_genesis.0,
                _ => unreachable!(),
            };
            if id == expected {
                return 2;
            }
        }
        let ids = if self.scenario == 1 {
            &fixtures.recovery_diamond.ids
        } else {
            &fixtures.device_chain.ids
        };
        i64::try_from(ids.iter().position(|entry| *entry == id).unwrap()).unwrap()
    }

    fn id_for(&self, fixtures: &Fixtures, node: usize) -> UserControlId {
        if self.scenario == 4 && self.target_kind == 1 && node == 0 {
            return fixtures.bootstrap_bad_key.0;
        }
        if self.scenario == 5 && node == 2 {
            return match self.target_kind {
                0 => fixtures.bad_precheck.0,
                1 => fixtures.bad_mgmt.0,
                2 => fixtures.replacement_genesis.0,
                _ => unreachable!(),
            };
        }
        if self.scenario == 1 {
            fixtures.recovery_diamond.ids[node]
        } else {
            fixtures.device_chain.ids[node]
        }
    }

    fn map_error(error: IntentError) -> i64 {
        match error {
            IntentError::RecoveryRequired => 10,
            IntentError::Rule(RuleError::StaleGeneration | RuleError::Locked) => 9,
            IntentError::UserSetupConflict => 8,
            IntentError::Rule(RuleError::WrongScope) => 6,
            IntentError::Rule(
                RuleError::Crypto(_)
                | RuleError::InvalidChange
                | RuleError::NotAuthorized
                | RuleError::WrongTerm
                | RuleError::DuplicateDevice
                | RuleError::ManagementHostUnavailable
                | RuleError::MissingControl(_),
            ) => 7,
            IntentError::Repository(
                RepositoryError::Unavailable | RepositoryError::OutcomeUnknown,
            ) => 11,
            other => panic!("unexpected user-control-round result: {other:?}"),
        }
    }

    fn start_round(&mut self, fixtures: &Fixtures, kind: usize) {
        let before = (self.audit.reads.get(), self.audit.commits.get());
        let outcome = if self.recovery_mode {
            let seeds = CanonicalSet::new(vec![if self.scenario == 1 {
                fixtures.recovery_diamond.ids[3]
            } else if kind == 0 {
                fixtures.device_chain.ids[0]
            } else {
                fixtures.bootstrap_bad_key.0
            }]);
            if let Some(discovery) = self.discovery.take() {
                let invalid_check = {
                    let mut inv = Box::pin(discovery.invalidated());
                    Future::poll(inv.as_mut(), &mut Context::from_waker(Waker::noop())).is_ready()
                };
                match self.receiver.start_recovery_user_control_round(
                    discovery,
                    &self.recovery_link,
                    &seeds,
                ) {
                    Ok(round) => {
                        assert!(!invalid_check);
                        self.target_kind = kind;
                        self.round = Some(round);
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            } else {
                match self.receiver.begin_recovery_user_control_round(
                    &fixtures.bob_material,
                    &self.recovery_link,
                    &seeds,
                ) {
                    Ok(round) => {
                        self.target_kind = kind;
                        self.round = Some(round);
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
        } else {
            let link = self.device_link.as_ref().unwrap();
            let seed = match kind {
                0 => fixtures.bad_precheck.0,
                1 => fixtures.bad_mgmt.0,
                2 => fixtures.replacement_genesis.0,
                _ => unreachable!(),
            };
            match self.receiver.begin_replica_user_control_round(
                &link.1,
                &link.0,
                &CanonicalSet::new(vec![seed]),
            ) {
                Ok(round) => {
                    self.target_kind = kind;
                    self.round = Some(round);
                    Ok(())
                }
                Err(error) => Err(error),
            }
        };
        assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
        self.result = match outcome {
            Ok(()) => 12,
            Err(error) => Self::map_error(error),
        };
    }

    fn set_user_setup(&mut self, fixtures: &Fixtures, kind: usize) {
        if kind == 0 {
            self.receiver
                .begin_user_setup(
                    RecoverySetupRequest {
                        operation: OperationId::from_bytes([0x90; 32]),
                        profile: IDENTITY_PROFILE,
                        target: RecoveryTargetId::from_bytes([0x91; 32]),
                    },
                    &mut Entropy(0x92),
                )
                .unwrap();
            self.user_setup = true;
        } else {
            self.receiver
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(fixtures.actors[1].genesis.clone()),
                        expected_user: fixtures.actors[1].subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x93),
                )
                .unwrap();
        }
        self.result = 12;
    }

    fn advance(&mut self, _fixtures: &Fixtures, kind: usize) {
        let round = self.round.as_mut().unwrap();
        let before = (self.audit.reads.get(), self.audit.commits.get());
        if kind > 0 {
            assert!(self.scenario == 2 && kind <= 2);
            self.fault.set(Some(if kind == 1 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
        }
        let outcome = if self.recovery_mode {
            if kind > 0 {
                unreachable!()
            } else {
                let mut entropy = Entropy(0x70);
                self.receiver.advance_recovery_user_control(
                    round,
                    &self.recovery_link,
                    &mut entropy,
                )
            }
        } else {
            let link = self.device_link.as_ref().unwrap();
            let mut entropy = Entropy(0x70);
            self.receiver
                .advance_replica_user_control(round, &link.1, &link.0, &mut entropy)
        };
        match outcome {
            Ok(ReplicaUserControlStep::Fetch(id)) => {
                assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
                assert!(self.fault.get().is_none());
                self.requested = Some(id);
                self.result = 1;
            }
            Ok(ReplicaUserControlStep::Retained(_id)) => {
                self.result = 3;
            }
            Ok(ReplicaUserControlStep::Complete) => {
                assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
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
                } else {
                    assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
                }
                self.result = code;
            }
        }
    }

    fn supply(&mut self, fixtures: &Fixtures, kind: usize, node: usize) {
        let expected = self.id_for(fixtures, node);
        let round = self.round.as_mut().unwrap();
        let before = (self.audit.reads.get(), self.audit.commits.get());
        let outcome = if self.recovery_mode {
            let response = match kind {
                0 => {
                    if self.scenario == 4 && self.target_kind == 1 && node == 0 {
                        fixtures.bootstrap_bad_key.1.clone()
                    } else {
                        fixtures.recovery_diamond.recovery_replies[node].clone()
                    }
                }
                1 => RecoveryUserControlResponse::Unavailable,
                2 => RecoveryUserControlResponse::Heads(CanonicalSet::new(vec![
                    fixtures.wrong_recovery_head,
                ])),
                _ => unreachable!(),
            };
            self.receiver.supply_recovery_user_control(
                round,
                &self.recovery_link,
                expected,
                response,
            )
        } else {
            let response = match kind {
                0 => {
                    if self.scenario == 5 && node == 2 {
                        match self.target_kind {
                            0 => fixtures.bad_precheck.1.clone(),
                            1 => fixtures.bad_mgmt.1.clone(),
                            2 => fixtures.replacement_genesis.1.clone(),
                            _ => unreachable!(),
                        }
                    } else {
                        fixtures.device_chain.device_replies[node].clone()
                    }
                }
                1 => ReplicaUserControlResponse::Unavailable,
                2 => ReplicaUserControlResponse::Head(expected),
                _ => unreachable!(),
            };
            let link = self.device_link.as_ref().unwrap();
            self.receiver
                .supply_replica_user_control(round, &link.1, &link.0, expected, response)
        };
        assert_eq!(
            (self.audit.reads.get(), self.audit.commits.get()),
            before,
            "Phase 1 supply performed repository IO"
        );
        self.result = match outcome {
            Ok(ReplicaUserControlRoundInput::Staged) => {
                if self.requested == Some(expected) {
                    self.requested = None;
                }
                2
            }
            Ok(ReplicaUserControlRoundInput::Retained) => 3,
            Ok(ReplicaUserControlRoundInput::Unavailable) => 5,
            Err(error) => Self::map_error(error),
        };
    }

    fn apply(&mut self, fixtures: &Fixtures, [action, kind, node, extra]: [i64; 4]) {
        assert_eq!(extra, 0);
        let kind = usize::try_from(kind).unwrap();
        let node = usize::try_from(node).unwrap();
        match action {
            1 => self.advance(fixtures, kind),
            2 => self.supply(fixtures, kind, node),
            3 => self.start_round(fixtures, kind),
            4 => self.set_user_setup(fixtures, kind),
            5 => {
                self.receiver.recover(&mut Entropy(0x71)).unwrap();
                self.pending = -1;
                self.blocked = false;
                self.result = 12;
            }
            6 => {
                self.receiver = Self::open(&self.repository, &self.audit, &self.fault, 0xf4);
                self.pending = -1;
                self.blocked = false;
                self.result = 12;
            }
            7 => {
                self.device_link = Some(fixtures.connect(&self.receiver));
                self.result = 12;
            }
            8 => {
                let link = self.device_link.as_ref().unwrap();
                self.round = Some(
                    self.receiver
                        .begin_replica_user_control_round(
                            &link.1,
                            &link.0,
                            &CanonicalSet::new(vec![fixtures.device_chain.ids[2]]),
                        )
                        .unwrap(),
                );
                self.requested = None;
                self.result = 12;
            }
            9 => {
                self.device_link.as_mut().unwrap().1.close();
                self.disturbed = true;
                self.result = 12;
            }
            10 => {
                self.receiver.lock().unwrap();
                self.locked = true;
                self.disturbed = true;
                self.result = 12;
            }
            11 => {
                let bob = &fixtures.actors[1];
                self.receiver.unlock(bob.subject, &bob.device).unwrap();
                self.locked = false;
                self.result = 12;
            }
            _ => panic!("unknown user-control-round action: {action}"),
        }
    }

    fn observation(&self, fixtures: &Fixtures) -> [i64; 11] {
        let requested = self.requested.map_or(-1, |id| self.node_of(fixtures, id));
        let flags = i64::from(self.user_setup)
            + 2 * i64::from(self.locked)
            + 4 * i64::from(self.disturbed)
            + 8 * i64::try_from(self.target_kind).unwrap();
        [
            fixtures.durable_mask(&self.repository, self.scenario),
            0,
            requested,
            i64::try_from(self.audit.commits.get()).unwrap(),
            i64::from(self.pending != -1),
            i64::from(self.blocked),
            i64::from(self.live()),
            i64::from(self.round_live()),
            self.result,
            i64::from(self.done),
            flags,
        ]
    }
}

#[test]
#[ignore = "requires TLC user-control-round graph; run verification/user-control/check.mjs"]
fn replays_tlc_user_control_round_graph() {
    let path = std::env::var_os("NOOSALT_USER_CONTROL_ROUND_TRACES")
        .expect("missing TLC user-control-round trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let scenario = usize::try_from(trace[0].event[1]).unwrap();
        assert!(scenario < 6);
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "user-control-round observation mismatch at scenario {scenario} trace step {index} line {}",
                step.line
            );
        }
    });
    assert!(counts.traces > 6 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} user-control-round transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
