use resource_service::ReplicaUserControlInput;

use super::*;

struct Fixtures {
    actors: [Actor; 2],
    source: Session,
    base: TestRepository,
    replies: [(UserControlId, ReplicaUserControlResponse); 10],
}

fn copy_repository(repository: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    }
}

impl Fixtures {
    fn new() -> Self {
        let actors = [Actor::new(10), Actor::new(30)];
        // Identity-only replication must not acquire a domain as a side effect.
        let mut source = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        for actor in &actors {
            source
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
        let (source, base) = snapshot(source);
        let bob = &actors[1];
        let device = DeviceSigningKey::generate(&mut Entropy(0x60)).unwrap();
        let changes = DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    bob.subject.user,
                    EndpointId::from_bytes([0x60; 32]),
                    [0x60; 32],
                    &device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        };
        let record = user_record(bob, bob.genesis.id(), changes.clone(), 0x61);
        let id = UserControlId::from_object_id(record.object_id());
        let exact = ReplicaUserControlResponse::Control(Box::new(record.clone()));
        let mut invalid = record;
        invalid.signature = Ed25519Signature::from_bytes([0; 64]);
        let invalid_id = UserControlId::from_object_id(invalid.object_id());
        let missing = user_record(
            bob,
            UserControlId::from_object_id(ObjectId::from_bytes([0xee; 32])),
            changes,
            0x62,
        );
        let missing_id = UserControlId::from_object_id(missing.object_id());
        let mut replacement = bob.genesis.clone();
        replacement.profile = IdentityProfileId::from_bytes([0xff; 32]);
        let replies = [
            (id, exact.clone()),
            (id, ReplicaUserControlResponse::Unavailable),
            (bob.genesis.id(), exact.clone()),
            (
                invalid_id,
                ReplicaUserControlResponse::Control(Box::new(invalid)),
            ),
            (
                missing_id,
                ReplicaUserControlResponse::Control(Box::new(missing)),
            ),
            (
                replacement.id(),
                ReplicaUserControlResponse::Genesis(Box::new(replacement)),
            ),
            (
                actors[0].genesis.id(),
                ReplicaUserControlResponse::Genesis(Box::new(actors[0].genesis.clone())),
            ),
            (id, ReplicaUserControlResponse::Head(id)),
            (
                bob.genesis.id(),
                ReplicaUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
            ),
            (id, exact),
        ];
        Self {
            actors,
            source,
            base,
            replies,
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

    fn durable(&self, repository: &TestRepository) -> bool {
        let cold = ResourceSession::open(
            copy_repository(repository),
            STORE,
            store_key(),
            &mut Entropy(0xf2),
        )
        .unwrap();
        cold.kernel()
            .unwrap()
            .identity(self.actors[1].subject.user)
            .unwrap()
            .has_control(self.replies[0].0)
    }
}

type Receiver = ResourceSession<AuditedRepository<FaultRepository>>;

struct Replay {
    receiver: Receiver,
    repository: TestRepository,
    audit: Audit,
    fault: Rc<Cell<Option<Fault>>>,
    link: Link,
    scenario: usize,
    durable: bool,
    pending: bool,
    locked: bool,
    disturbed: bool,
    fault_used: bool,
    result: i64,
}

impl Replay {
    fn new(fixtures: &Fixtures, scenario: usize) -> Self {
        let repository = copy_repository(&fixtures.base);
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        let receiver = Self::open(&repository, &audit, &fault, 0xf3);
        let link = fixtures.connect(&receiver);
        Self {
            receiver,
            repository,
            audit,
            fault,
            link,
            scenario,
            durable: false,
            pending: false,
            locked: false,
            disturbed: false,
            fault_used: false,
            result: -1,
        }
    }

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

    fn live(&self) -> bool {
        self.receiver.kernel().is_ok_and(|kernel| {
            kernel
                .check_device_session(&self.link.1, &self.link.0)
                .is_ok()
        })
    }

    fn supply(&mut self, fixtures: &Fixtures, kind: usize) {
        assert!(kind < 10 && (self.scenario == 3 || kind == 0));
        let will_write = kind == 0 && !self.durable && self.live();
        let will_fail = will_write && matches!(self.scenario, 1 | 2) && !self.fault_used;
        if will_fail {
            self.fault.set(Some(if self.scenario == 1 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            self.fault_used = true;
        }
        let (id, response) = &fixtures.replies[kind];
        let other_connection = AuthenticatedConnection::new(
            fixtures.actors[1].genesis.device.endpoint,
            fixtures.actors[0].genesis.device.endpoint,
            SessionRole::Responder,
        );
        let connection = if kind == 9 {
            &other_connection
        } else {
            &self.link.0
        };
        let before = (self.audit.reads.get(), self.audit.commits.get());
        let result = if will_write {
            self.receiver.receive_replica_user_control(
                &self.link.1,
                connection,
                *id,
                response.clone(),
                &mut Entropy(0x70),
            )
        } else {
            self.receiver.receive_replica_user_control(
                &self.link.1,
                connection,
                *id,
                response.clone(),
                &mut NoEntropy,
            )
        };
        self.result = match result {
            Ok(ReplicaUserControlInput::Retained) => 1,
            Ok(ReplicaUserControlInput::Unavailable) => 2,
            Err(IntentError::Rule(RuleError::WrongScope)) => 3,
            Err(IntentError::Rule(RuleError::NotAuthorized)) => 4,
            Err(IntentError::Rule(RuleError::MissingControl(_))) => 5,
            Err(IntentError::RecoveryRequired) => 6,
            Err(IntentError::Rule(RuleError::StaleGeneration | RuleError::Locked)) => 7,
            Err(IntentError::Rule(RuleError::Crypto(_))) => 8,
            Err(IntentError::Repository(
                RepositoryError::Unavailable | RepositoryError::OutcomeUnknown,
            )) => 9,
            other => panic!("unexpected control-intake result: {other:?}"),
        };
        if will_write {
            assert_eq!(self.audit.commits.get(), before.1 + 1);
            self.durable = fixtures.durable(&self.repository);
            self.pending = will_fail;
        } else {
            assert_eq!(
                (self.audit.reads.get(), self.audit.commits.get()),
                before,
                "rejection or retained retry performed repository IO"
            );
        }
        assert!(self.fault.get().is_none(), "commit fault was not exercised");
    }

    fn apply(&mut self, fixtures: &Fixtures, [action, kind, node, extra]: [i64; 4]) {
        assert_eq!([node, extra], [0, 0]);
        if action == 1 {
            self.supply(fixtures, usize::try_from(kind).unwrap());
            return;
        }
        assert_eq!(kind, 0);
        match action {
            2 => {
                assert!(!self.live() && !self.locked);
                self.link = fixtures.connect(&self.receiver);
            }
            3 => {
                self.receiver.recover(&mut Entropy(0x71)).unwrap();
                self.pending = false;
                self.durable = fixtures.durable(&self.repository);
            }
            4 => {
                // Raw teardown intentionally discards only in-process pending
                // state. Open the same actual encrypted repository afresh.
                self.receiver = Self::open(&self.repository, &self.audit, &self.fault, 0xf4);
                self.pending = false;
                self.durable = fixtures.durable(&self.repository);
            }
            5 => {
                self.link.1.close();
                self.disturbed = true;
            }
            6 => {
                self.receiver.lock().unwrap();
                self.locked = true;
                self.disturbed = true;
            }
            7 => {
                let bob = &fixtures.actors[1];
                self.receiver.unlock(bob.subject, &bob.device).unwrap();
                self.locked = false;
            }
            _ => panic!("unknown control-intake action"),
        }
        self.result = 10;
    }

    fn observation(&self) -> [i64; 11] {
        [
            i64::from(self.durable),
            i64::from(self.pending),
            i64::from(self.receiver.kernel().is_ok()),
            i64::from(self.locked),
            i64::from(self.live()),
            i64::from(self.disturbed),
            i64::from(self.fault_used),
            0,
            self.result,
            0,
            0,
        ]
    }
}

#[test]
#[ignore = "requires TLC user-control graph; run the user-control checker through mise"]
fn replays_tlc_user_control_graph() {
    let path = std::env::var_os("NOOSALT_USER_CONTROL_TRACES")
        .expect("missing TLC user-control trace artifact");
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
                "user-control observation mismatch at line {}",
                step.line
            );
        }
    });
    assert!(counts.traces > 4 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} user-control transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
