// Finite public-API replay for publication and receipt boundaries, not a
// cryptographic proof, arbitrary file-graph model or complete Rust refinement.
use replica_kernel::ReplicaFileIntake;

use super::*;

const SCENARIOS: usize = 14;
type Event = [i64; 4];
type Observation = [i64; 12];
type OldRound<'a> = (
    ReplicaBodyRound<'a>,
    AuthenticatedConnection,
    Rc<RefCell<DeviceSession>>,
    ReplicaInvalidated,
);

fn version(scenario: usize) -> usize {
    match scenario {
        1 => 1,
        11..=13 => 2,
        _ => 0,
    }
}

fn selection(scenario: usize) -> ReplicaBodySelection {
    match scenario {
        11 => ReplicaBodySelection::Range(1..2),
        12 | 13 => ReplicaBodySelection::Range(1..1),
        _ => ReplicaBodySelection::Full,
    }
}

fn selected_count(scenario: usize) -> usize {
    match scenario {
        1 => 1,
        11 => 3,
        12 | 13 => 0,
        _ => 2,
    }
}

struct MeasuredEntropy {
    inner: Entropy,
    calls: usize,
}
impl EntropySource for MeasuredEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.calls += 1;
        self.inner.fill_256_bits(output)
    }
}

struct Replay<'a> {
    receiver: Receiver,
    round: ReplicaBodyRound<'a>,
    invalidated: ReplicaInvalidated,
    observer: ReplicaFileIntake,
    old: Option<OldRound<'a>>,
    scenario: usize,
    acknowledged: i64,
    pending: i64,
    change: i64,
    completed: bool,
    result: i64,
    value: i64,
}

impl<'a> Replay<'a> {
    fn new(fixtures: &'a Fixtures, scenario: usize) -> Self {
        let mut receiver = Receiver::new(fixtures);
        let root = &fixtures.bodies[0].root;
        if scenario == 2 {
            receiver
                .session
                .cache_object(&mut receiver.objects, root, &mut Entropy(0xa0))
                .unwrap();
        } else if scenario == 3 {
            receiver
                .objects
                .inner
                .inner
                .bytes
                .borrow_mut()
                .insert(root.id(), root.clone());
        }
        let round = receiver.selected_round(fixtures, version(scenario), selection(scenario));
        let invalidated = round.invalidated();
        let observer = receiver.intake_at(fixtures, version(scenario));
        receiver.audit.commits.set(0);
        receiver.audit.reads.set(0);
        Self {
            receiver,
            round,
            invalidated,
            observer,
            old: None,
            scenario,
            acknowledged: 0,
            pending: -1,
            change: 0,
            completed: false,
            result: -1,
            value: -1,
        }
    }

    fn body<'b>(&self, fixtures: &'b Fixtures) -> &'b Body {
        &fixtures.bodies[version(self.scenario)]
    }

    fn index(&self, fixtures: &Fixtures, id: ObjectId) -> i64 {
        let body = self.body(fixtures);
        i64::try_from(
            std::iter::once(&body.root)
                .chain(&body.chunks)
                .position(|object| object.id() == id)
                .expect("unexpected body replay object"),
        )
        .unwrap()
    }

    fn record_error(&mut self, error: IntentError) {
        self.result = match error {
            IntentError::Rule(RuleError::WrongScope) => 0,
            IntentError::Repository(RepositoryError::Unavailable) if self.scenario == 4 => 6,
            IntentError::Repository(RepositoryError::Unavailable) if self.scenario == 5 => 7,
            IntentError::Repository(RepositoryError::OutcomeUnknown) if self.scenario == 6 => 8,
            IntentError::RecoveryRequired => 9,
            IntentError::Rule(RuleError::StaleGeneration) => 10,
            other => panic!("unexpected body replay error: {other:?}"),
        };
    }

    fn apply(&mut self, fixtures: &'a Fixtures, event: Event) {
        assert_eq!(event[3], 0, "unknown body replay payload");
        let audit = self.receiver.audit.clone();
        let before = (
            audit.reads.get(),
            audit.commits.get(),
            self.receiver.objects.inner.reads.get(),
            self.receiver.objects.inner.inner.publications.get(),
        );
        let checkpoint = self
            .receiver
            .session
            .kernel()
            .ok()
            .map(Kernel::control_checkpoint);
        let mut entropy = MeasuredEntropy {
            inner: Entropy(0xa0),
            calls: 0,
        };
        self.value = -1;
        match event[0] {
            1 => {
                assert_eq!(event[2], 0);
                let kind = argument(event[1], 2);
                if kind == 1 {
                    assert_eq!(self.change, 0);
                    match self.scenario {
                        4 => self
                            .receiver
                            .objects
                            .inner
                            .inner
                            .fault
                            .set(Some(Fault::BeforeCommit)),
                        5 => self.receiver.fault.set(Some(Fault::BeforeCommit)),
                        6 => self.receiver.fault.set(Some(Fault::AfterCommit)),
                        9 => {
                            *self.receiver.objects.on_publish.borrow_mut() =
                                Some(self.receiver.close_callback())
                        }
                        10 => *audit.on_commit.borrow_mut() = Some(self.receiver.close_callback()),
                        _ => panic!("unknown body interruption"),
                    }
                    self.change = 1;
                }
                match self.receiver.advance(&mut self.round, &mut entropy) {
                    Ok(ReplicaBodyFetchStep::Fetch(id)) => {
                        self.result = 1;
                        self.value = self.index(fixtures, id);
                    }
                    Ok(ReplicaBodyFetchStep::Retained(id)) => {
                        self.result = 2;
                        self.value = self.index(fixtures, id);
                        self.acknowledged |= 1 << self.value;
                        self.pending = -1;
                    }
                    Ok(ReplicaBodyFetchStep::Complete) => {
                        self.result = 4;
                        self.completed = true;
                    }
                    Err(error) => self.record_error(error),
                }
            }
            2 => {
                let kind = argument(event[1], 2);
                let object = argument(event[2], selected_count(self.scenario));
                let body = self.body(fixtures);
                let original = std::iter::once(&body.root)
                    .chain(&body.chunks)
                    .nth(object)
                    .unwrap();
                let expected = original.id();
                let supplied = if kind == 0 {
                    original
                } else if self.scenario == 1 {
                    &fixtures.bodies[0].root
                } else if object == 0 {
                    &body.chunks[0]
                } else {
                    &body.root
                };
                match self.receiver.supply(&mut self.round, expected, supplied) {
                    Ok(ReplicaBodyInput::WaitingPublication) => {
                        self.result = 3;
                        self.pending = i64::try_from(object).unwrap();
                    }
                    Ok(ReplicaBodyInput::Retained) => {
                        self.result = 2;
                        self.value = i64::try_from(object).unwrap();
                        self.acknowledged |= 1 << object;
                    }
                    Err(error) => self.record_error(error),
                }
            }
            3 => {
                assert!([7, 13].contains(&self.scenario));
                assert_eq!(self.change, 0);
                self.receiver.device.borrow_mut().close();
                self.change = 1;
                self.result = 5;
            }
            4 => {
                let cold = ResourceSession::open(
                    TestRepository {
                        records: Rc::new(RefCell::new(
                            self.receiver.repository.records.borrow().clone(),
                        )),
                    },
                    STORE,
                    store_key(),
                    &mut Entropy(0xf6),
                )
                .unwrap();
                let body = self.body(fixtures);
                let objects: Vec<_> = std::iter::once(&body.root).chain(&body.chunks).collect();
                let durable: i64 = objects
                    .iter()
                    .enumerate()
                    .map(|(i, object)| {
                        i64::from(
                            cold.retention().unwrap().object_state(object.id())
                                == ObjectState::Present,
                        ) << i
                    })
                    .sum();
                let physical: i64 = objects
                    .iter()
                    .enumerate()
                    .map(|(i, object)| {
                        i64::from(
                            self.receiver
                                .objects
                                .inner
                                .inner
                                .bytes
                                .borrow()
                                .contains_key(&object.id()),
                        ) << i
                    })
                    .sum();
                self.result = 5;
                self.value = durable + 4 * physical;
            }
            5 => {
                self.receiver.session.recover(&mut entropy).unwrap();
                self.result = 5;
            }
            6 => {
                assert_eq!((self.scenario, self.change), (8, 0));
                self.receiver.session = ResourceSession::open(
                    AuditedRepository {
                        inner: FaultRepository {
                            inner: self.receiver.repository.clone(),
                            fault: self.receiver.fault.clone(),
                        },
                        audit: audit.clone(),
                    },
                    STORE,
                    store_key(),
                    &mut entropy,
                )
                .unwrap();
                self.change = 1;
                self.result = 5;
            }
            7 => {
                assert_eq!(self.change, 1);
                assert!(self.old.is_none());
                let (source, (connection, device)) = connect(
                    fixtures.sender.kernel().unwrap(),
                    &fixtures.actors[0],
                    self.receiver.session.kernel().unwrap(),
                    &fixtures.actors[1],
                );
                self.receiver.source = source;
                let old_connection = std::mem::replace(&mut self.receiver.connection, connection);
                let old_device =
                    std::mem::replace(&mut self.receiver.device, Rc::new(RefCell::new(device)));
                let new_round = self.receiver.selected_round(
                    fixtures,
                    version(self.scenario),
                    selection(self.scenario),
                );
                let old_round = std::mem::replace(&mut self.round, new_round);
                let invalidated = self.round.invalidated();
                let old_invalidated = std::mem::replace(&mut self.invalidated, invalidated);
                self.old = Some((old_round, old_connection, old_device, old_invalidated));
                self.observer = self.receiver.intake_at(fixtures, version(self.scenario));
                self.pending = -1;
                self.completed = false;
                self.result = 5;
            }
            8 => {
                let kind = argument(event[1], 2);
                let root = &self.body(fixtures).root;
                let (old, connection, _, _) = self.old.as_mut().unwrap();
                let error = if kind == 0 {
                    self.receiver
                        .session
                        .advance_replica_body(
                            &mut self.receiver.objects,
                            connection,
                            old,
                            &mut NoEntropy,
                        )
                        .unwrap_err()
                } else {
                    self.receiver
                        .session
                        .supply_replica_body(connection, old, root.id(), root.clone())
                        .unwrap_err()
                };
                self.record_error(error);
            }
            _ => panic!("unknown body replay action"),
        }
        if ![1, 2, 8].contains(&event[0]) {
            assert_eq!(event[1..], [0, 0, 0]);
        }
        if [1, 2, 8].contains(&event[0]) {
            assert_eq!(
                audit.reads.get(),
                before.0,
                "body transfer read metadata material"
            );
            assert_eq!(
                entropy.calls,
                2 * (audit.commits.get() - before.1),
                "non-transaction body work consumed entropy"
            );
            if let (Some(before), Ok(kernel)) = (checkpoint, self.receiver.session.kernel()) {
                assert_eq!(kernel.control_checkpoint(), before);
            }
        }
        if [2, 8].contains(&event[0]) || ([12, 13].contains(&self.scenario) && event[0] == 1) {
            assert_eq!(
                (
                    audit.commits.get(),
                    self.receiver.objects.inner.reads.get(),
                    self.receiver.objects.inner.inner.publications.get()
                ),
                (before.1, before.2, before.3)
            );
        }
        assert!(self.receiver.fault.get().is_none());
        assert!(self.receiver.objects.inner.inner.fault.get().is_none());
    }

    fn observation(&mut self, fixtures: &Fixtures) -> Observation {
        let (durable, live, blocked) = match self.receiver.session.kernel() {
            Ok(kernel) => {
                assert_eq!(kernel.retained_fact_count(), fixtures.versions.len() as u64);
                assert!(
                    fixtures
                        .versions
                        .iter()
                        .all(|version| !kernel.authority(DOMAIN).unwrap().is_confirmed(*version))
                );
                let durable = std::iter::once(&self.body(fixtures).root)
                    .chain(&self.body(fixtures).chunks)
                    .enumerate()
                    .map(|(i, object)| {
                        i64::from(
                            self.receiver
                                .session
                                .retention()
                                .unwrap()
                                .object_state(object.id())
                                == ObjectState::Present,
                        ) << i
                    })
                    .sum();
                (
                    durable,
                    kernel
                        .replica_file_intake_content(&self.observer, &self.receiver.connection)
                        .is_ok(),
                    false,
                )
            }
            Err(IntentError::RecoveryRequired) => (-1, false, true),
            Err(other) => panic!("unexpected body session status: {other:?}"),
        };
        let io = (
            self.receiver.audit.reads.get(),
            self.receiver.audit.commits.get(),
            self.receiver.objects.inner.reads.get(),
            self.receiver.objects.inner.inner.publications.get(),
        );
        let request = match self.round.request() {
            Some(ReplicaBodyRequest::At { ordinal }) => i64::try_from(ordinal).unwrap(),
            None => -1,
            Some(ReplicaBodyRequest::Next) => panic!("a receiver must bind its exact position"),
        };
        if !blocked {
            assert_eq!(is_invalidated(&mut self.invalidated), !live);
            if let Some((_, _, _, invalidated)) = &mut self.old {
                assert!(is_invalidated(invalidated));
            }
        }
        assert_eq!(
            self.receiver
                .session
                .check_replica_body_round(
                    &self.receiver.objects,
                    &self.receiver.connection,
                    &self.round,
                )
                .is_ok(),
            live,
            "decoded-reply barrier disagrees with the original intake",
        );
        assert_eq!(
            io,
            (
                self.receiver.audit.reads.get(),
                self.receiver.audit.commits.get(),
                self.receiver.objects.inner.reads.get(),
                self.receiver.objects.inner.inner.publications.get(),
            )
        );
        if live && durable == (1 << selected_count(self.scenario)) - 1 && self.scenario < 11 {
            assert_eq!(
                self.receiver
                    .session
                    .retention()
                    .unwrap()
                    .evaluate(&selected(self.body(fixtures)))
                    .unwrap()
                    .objects()
                    .len(),
                0
            );
        }
        if live && durable == 7 && self.scenario == 11 {
            assert!(matches!(
                self.receiver
                    .session
                    .retention()
                    .unwrap()
                    .evaluate(&selected(self.body(fixtures))),
                Err(RetentionError::IncompleteClosure(_))
            ));
        }
        [
            durable,
            self.acknowledged,
            i64::from(blocked),
            i64::from(live),
            self.change,
            i64::from(self.old.is_some()),
            i64::from(self.completed),
            self.pending,
            self.result,
            self.value,
            i64::try_from(self.receiver.audit.commits.get()).unwrap(),
            request,
        ]
    }
}

fn argument(value: i64, count: usize) -> usize {
    let value = usize::try_from(value).expect("negative body argument");
    assert!(value < count, "unknown body argument");
    value
}

#[test]
#[ignore = "requires TLC replica-body graph; run node verification/replica-body/check.mjs through mise"]
fn replays_tlc_replica_body_graph() {
    let path = std::env::var_os("NOOSALT_REPLICA_BODY_TRACES")
        .expect("missing TLC replica-body trace artifact");
    let counts = trace_replay::replay::<_, 12>(path, Fixtures::new, |fixtures, trace| {
        let mut replay = Replay::new(fixtures, argument(trace[0].event[1], SCENARIOS));
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "body observation mismatch at line {}",
                step.line
            );
        }
    });
    assert!(
        counts.traces > SCENARIOS && counts.transitions > 0,
        "empty body replay"
    );
    println!(
        "Replayed {} TLC traces and {} replica-body transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
