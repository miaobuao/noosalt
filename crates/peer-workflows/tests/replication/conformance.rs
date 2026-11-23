// Bounded public service API replay. Qualified control, source material and
// three valid originals are fixtures, not a network/cryptographic proof.
// Initial and renewed rounds derive the same head from one persistent file
// wish; metadata progress must never end or rewrite that independent workflow.
use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

use peer_workflows::{
    FileFetchIntent, FileFetchPhase, ReplicaBodySelection, ReplicaMetadataInput,
    ReplicaMetadataRound, ReplicaMetadataSource, ReplicaMetadataStep,
};
use protocol_types::replication::{ReplicaMetadataRequest, ReplicaMetadataResponse};
use replica_kernel::{ReplicaInvalidated, ReplicaView};

use super::*;

const SCENARIOS: usize = 8;
const FETCH: FileFetchId = FileFetchId::from_bytes([0xa7; 32]);
type Event = [i64; 4];
type Observation = [i64; 11];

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

fn copy_repository(repository: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    }
}

struct Fixtures {
    actors: [Actor; 2],
    sender: Session,
    facts: [SignedResourceFact; 3],
    bases: [TestRepository; 2],
}

impl Fixtures {
    fn new() -> Self {
        let actors = [Actor::new(10), Actor::new(30)];
        let (mut sender, receiver, base, _) = sessions(&actors[0], &actors[1], |inner| inner);
        drop(receiver);
        let root = file(sender.kernel().unwrap(), &actors[0], vec![], 1);
        let middle = file(sender.kernel().unwrap(), &actors[0], vec![root.id()], 2);
        let head = file(sender.kernel().unwrap(), &actors[0], vec![middle.id()], 3);
        let facts = [root, middle, head].map(|fact| fact.original().clone());
        for fact in &facts {
            sender
                .retain_history_candidate(fact, &mut Entropy(0xa0))
                .unwrap();
        }
        let mut rooted = ResourceSession::open(
            copy_repository(&base),
            STORE,
            store_key(),
            &mut Entropy(0xf3),
        )
        .unwrap();
        rooted
            .retain_history_candidate(&facts[0], &mut Entropy(0xa0))
            .unwrap();
        Self {
            actors,
            sender,
            facts,
            bases: [base, rooted.into_repository()],
        }
    }

    fn fact_index(&self, id: FactId) -> usize {
        self.facts
            .iter()
            .position(|fact| fact.id() == id)
            .expect("unexpected replay fact")
    }

    fn present(&self, kernel: &Kernel, caller: &replica_kernel::Caller) -> i64 {
        let read = kernel.open_read(caller, DOMAIN, RESOURCE, &[]).unwrap();
        let history = kernel.file_history(&read).unwrap();
        assert_eq!(
            kernel.retained_fact_count(),
            history.versions().len() as u64
        );
        history
            .versions()
            .iter()
            .map(|id| 1 << self.fact_index(*id))
            .sum()
    }
}

fn wish(fixtures: &Fixtures) -> FileFetchIntent {
    FileFetchIntent {
        target: target(),
        version: fixtures.facts[2].id(),
        selection: ReplicaBodySelection::Full,
    }
}

fn local(
    receiver: &ResourceSession<impl Repository>,
    fixtures: &Fixtures,
) -> replica_kernel::LocalWorkHandle {
    let kernel = receiver.kernel().unwrap();
    kernel
        .open_local_work(&fixtures.actors[1].caller(kernel))
        .unwrap()
}

fn begin_wish_round(
    receiver: &ResourceSession<impl Repository>,
    intake: ReplicaIntake,
    link: &Link,
    fixtures: &Fixtures,
) -> ReplicaMetadataRound {
    assert_eq!(intake.subject(), fixtures.actors[1].subject);
    receiver
        .begin_file_fetch_metadata(&local(receiver, fixtures), FETCH, intake, &link.0)
        .unwrap()
}

fn assert_pending_wish(receiver: &ResourceSession<impl Repository>, fixtures: &Fixtures) {
    let handle = local(receiver, fixtures);
    let status = receiver.file_fetch_status(&handle, FETCH).unwrap();
    assert_eq!(status.intent, wish(fixtures));
    assert_eq!(status.phase, FileFetchPhase::Pending);
}

struct Replay {
    receiver: ResourceSession<AuditedRepository<FaultRepository>>,
    repository: TestRepository,
    audit: Audit,
    fault: Rc<Cell<Option<Fault>>>,
    link: Link,
    provider: Link,
    source: ReplicaMetadataSource,
    precise: ReplicaView,
    observer: ReplicaIntake,
    round: ReplicaMetadataRound,
    invalidated: ReplicaInvalidated,
    old: Option<(ReplicaMetadataRound, Link, ReplicaInvalidated)>,
    caller: replica_kernel::Caller,
    asked: BTreeSet<usize>,
    waiting: BTreeSet<usize>,
    acknowledged: i64,
    change: i64,
    completed: bool,
    session_open: bool,
    scenario: usize,
    result: i64,
    value: i64,
}

impl Replay {
    fn new(fixtures: &Fixtures, scenario: usize) -> Self {
        let repository = copy_repository(&fixtures.bases[usize::from(scenario == 5)]);
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        let mut receiver = ResourceSession::open(
            AuditedRepository {
                inner: FaultRepository {
                    inner: repository.clone(),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            },
            STORE,
            store_key(),
            &mut Entropy(0xf4),
        )
        .unwrap();
        receiver
            .request_file_fetch(
                &local(&receiver, fixtures),
                FETCH,
                wish(fixtures),
                &mut Entropy(0xa1),
            )
            .unwrap();
        let (provider, link) = connect(
            fixtures.sender.kernel().unwrap(),
            &fixtures.actors[0],
            receiver.kernel().unwrap(),
            &fixtures.actors[1],
        );
        let source = source::open(&fixtures.sender, &provider, target(), ResourceKind::File);
        let precise = source::view(&fixtures.sender, &provider, target());
        let intake = || {
            receiver
                .kernel()
                .unwrap()
                .open_replica_intake(&link.1, &link.0, target())
                .unwrap()
        };
        let observer = intake();
        let round = begin_wish_round(&receiver, intake(), &link, fixtures);
        let invalidated = round.invalidated();
        let caller = fixtures.actors[1].caller(receiver.kernel().unwrap());
        audit.reads.set(0);
        audit.commits.set(0);
        Self {
            receiver,
            repository,
            audit,
            fault,
            link,
            provider,
            source,
            precise,
            observer,
            round,
            invalidated,
            old: None,
            caller,
            asked: BTreeSet::new(),
            waiting: BTreeSet::new(),
            acknowledged: 0,
            change: 0,
            completed: false,
            session_open: true,
            scenario,
            result: -1,
            value: -1,
        }
    }

    fn arm_fault(&mut self) {
        assert!(matches!(self.scenario, 2 | 3));
        assert_eq!(self.change, 0);
        assert!(self.fault.get().is_none());
        self.fault.set(Some(if self.scenario == 2 {
            Fault::BeforeCommit
        } else {
            Fault::AfterCommit
        }));
        self.change = 1;
    }

    fn reject(error: IntentError) -> i64 {
        match error {
            IntentError::Rule(RuleError::WrongScope) => 0,
            IntentError::RecoveryRequired => 6,
            IntentError::Rule(RuleError::StaleGeneration) => 7,
            IntentError::Repository(RepositoryError::Unavailable) => 8,
            IntentError::Repository(RepositoryError::OutcomeUnknown) => 9,
            other => panic!("unexpected replica-metadata rejection: {other:?}"),
        }
    }

    fn apply(&mut self, fixtures: &Fixtures, event: Event) {
        assert_eq!(event[3], 0, "unknown metadata event payload");
        if event[0] != 2 {
            assert_eq!(event[2], 0, "unknown metadata fact payload");
        }
        let before = (self.audit.reads.get(), self.audit.commits.get());
        let control = self.receiver.kernel().ok().map(Kernel::control_checkpoint);
        let present = self
            .receiver
            .kernel()
            .map_or(0, |kernel| fixtures.present(kernel, &self.caller));
        let mut entropy = MeasuredEntropy {
            inner: Entropy(0xb0),
            calls: 0,
        };
        self.value = -1;
        let mut no_io = false;
        self.result = match event[0] {
            1 => {
                if argument(event[1], 2) == 1 {
                    self.arm_fault();
                }
                match self.receiver.advance_replica_metadata(
                    &mut self.round,
                    &self.link.0,
                    &mut entropy,
                ) {
                    Ok(ReplicaMetadataStep::Fetch(id)) => {
                        let fact = fixtures.fact_index(id);
                        self.asked.insert(fact);
                        self.value = i64::try_from(fact).unwrap();
                        no_io = true;
                        1
                    }
                    Ok(ReplicaMetadataStep::Retained(id)) => {
                        let fact = fixtures.fact_index(id);
                        self.acknowledged |= 1 << fact;
                        self.waiting.remove(&fact);
                        self.value = i64::try_from(fact).unwrap();
                        no_io = present & (1 << fact) != 0;
                        2
                    }
                    Ok(ReplicaMetadataStep::Complete) => {
                        self.completed = true;
                        no_io = true;
                        4
                    }
                    Err(error) => Self::reject(error),
                }
            }
            2 => {
                let kind = argument(event[1], 3);
                let fact = argument(event[2], 3);
                if kind == 2 {
                    self.arm_fault();
                }
                let was_retained = present & (1 << fact) != 0;
                no_io = kind == 1
                    || !self.asked.contains(&fact)
                    || self.waiting.contains(&fact)
                    || was_retained;
                let id = fixtures.facts[if kind == 1 { (fact + 1) % 3 } else { fact }].id();
                let request = ReplicaMetadataRequest::Fact(id);
                let response =
                    source::exchange(&fixtures.sender, &self.source, &self.provider.0, request);
                assert_eq!(
                    fixtures
                        .sender
                        .reply_replica_fact(&self.precise, &self.provider.0, id,)
                        .unwrap(),
                    response,
                );
                let ReplicaMetadataResponse::Fact(original) = response else {
                    panic!("source lost replay original")
                };
                match self.receiver.supply_replica_metadata(
                    &mut self.round,
                    &self.link.0,
                    fixtures.facts[fact].id(),
                    &original,
                    &mut entropy,
                ) {
                    Ok(ReplicaMetadataInput::Retained) => {
                        self.acknowledged |= 1 << fact;
                        self.waiting.remove(&fact);
                        self.value = i64::try_from(fact).unwrap();
                        2
                    }
                    Ok(ReplicaMetadataInput::WaitingDependencies) => {
                        self.waiting.insert(fact);
                        3
                    }
                    Err(error) => Self::reject(error),
                }
            }
            3 => {
                assert_eq!(event[1], 0);
                assert_eq!((self.scenario, self.change), (1, 0));
                self.link.1.close();
                self.session_open = false;
                self.change = 1;
                no_io = true;
                5
            }
            4 => {
                assert_eq!(event[1], 0);
                let cold = ResourceSession::open(
                    self.repository.clone(),
                    STORE,
                    store_key(),
                    &mut Entropy(0xf5),
                )
                .unwrap();
                let kernel = cold.kernel().unwrap();
                self.value = fixtures.present(kernel, &fixtures.actors[1].caller(kernel));
                assert_pending_wish(&cold, fixtures);
                no_io = true;
                5
            }
            5 => {
                assert_eq!(event[1], 0);
                assert!(matches!(
                    self.receiver.kernel(),
                    Err(IntentError::RecoveryRequired)
                ));
                self.receiver.recover(&mut Entropy(0xf6)).unwrap();
                self.caller = fixtures.actors[1].caller(self.receiver.kernel().unwrap());
                5
            }
            6 => {
                assert_eq!(event[1], 0);
                assert_eq!((self.scenario, self.change), (4, 0));
                self.receiver = ResourceSession::open(
                    AuditedRepository {
                        inner: FaultRepository {
                            inner: self.repository.clone(),
                            fault: self.fault.clone(),
                        },
                        audit: self.audit.clone(),
                    },
                    STORE,
                    store_key(),
                    &mut Entropy(0xf7),
                )
                .unwrap();
                self.caller = fixtures.actors[1].caller(self.receiver.kernel().unwrap());
                self.change = 1;
                5
            }
            7 => {
                assert_eq!(event[1], 0);
                assert_eq!(self.change, 1);
                assert!(self.old.is_none());
                let (provider, link) = connect(
                    fixtures.sender.kernel().unwrap(),
                    &fixtures.actors[0],
                    self.receiver.kernel().unwrap(),
                    &fixtures.actors[1],
                );
                let intake = || {
                    self.receiver
                        .kernel()
                        .unwrap()
                        .open_replica_intake(&link.1, &link.0, target())
                        .unwrap()
                };
                let observer = intake();
                let round = begin_wish_round(&self.receiver, intake(), &link, fixtures);
                let invalidated = round.invalidated();
                self.old = Some((
                    std::mem::replace(&mut self.round, round),
                    std::mem::replace(&mut self.link, link),
                    std::mem::replace(&mut self.invalidated, invalidated),
                ));
                self.source =
                    source::open(&fixtures.sender, &provider, target(), ResourceKind::File);
                self.precise = source::view(&fixtures.sender, &provider, target());
                self.provider = provider;
                self.observer = observer;
                self.asked.clear();
                self.waiting.clear();
                self.completed = false;
                self.session_open = true;
                no_io = true;
                5
            }
            8 => {
                let (round, link, _) = self.old.as_mut().expect("missing old metadata round");
                let error = if argument(event[1], 2) == 0 {
                    self.receiver
                        .advance_replica_metadata(round, &link.0, &mut NoEntropy)
                        .unwrap_err()
                } else {
                    self.receiver
                        .supply_replica_metadata(
                            round,
                            &link.0,
                            fixtures.facts[2].id(),
                            &fixtures.facts[2],
                            &mut NoEntropy,
                        )
                        .unwrap_err()
                };
                no_io = true;
                Self::reject(error)
            }
            9 => {
                assert_eq!(event[1], 0);
                assert!(matches!(self.scenario, 6 | 7));
                let count = if self.scenario == 6 { 1 } else { 3 };
                for original in &fixtures.facts[..count] {
                    self.receiver
                        .retain_history_candidate(original, &mut entropy)
                        .unwrap();
                }
                5
            }
            _ => panic!("unknown metadata action"),
        };
        if matches!(self.result, 0 | 6 | 7) {
            no_io = true;
        }
        if no_io {
            assert_eq!((self.audit.reads.get(), self.audit.commits.get()), before);
            assert_eq!(entropy.calls, 0);
        }
        if matches!(event[0], 1 | 2 | 9) {
            assert_eq!(entropy.calls, 2 * (self.audit.commits.get() - before.1));
            if let (Some(before), Ok(kernel)) = (control, self.receiver.kernel()) {
                assert_eq!(kernel.control_checkpoint(), before);
            }
        }
        assert!(
            self.fault.get().is_none(),
            "injected fault was not exercised"
        );
    }

    fn observation(&mut self, fixtures: &Fixtures) -> Observation {
        let (present, live, blocked) = match self.receiver.kernel() {
            Ok(kernel) => (
                fixtures.present(kernel, &self.caller),
                kernel.check_replica_intake(&self.observer, &self.link.0) == Ok(()),
                false,
            ),
            Err(IntentError::RecoveryRequired) => (-1, false, true),
            Err(other) => panic!("unexpected replica session status: {other:?}"),
        };
        let io = (self.audit.reads.get(), self.audit.commits.get());
        if !blocked {
            assert_pending_wish(&self.receiver, fixtures);
            let mut cx = Context::from_waker(Waker::noop());
            assert_eq!(
                Pin::new(&mut self.invalidated).poll(&mut cx).is_ready(),
                !live
            );
            if !live {
                assert!(
                    Pin::new(&mut self.observer.invalidated())
                        .poll(&mut cx)
                        .is_ready()
                );
            }
            if let Some((_, _, invalidated)) = &mut self.old {
                assert!(Pin::new(invalidated).poll(&mut cx).is_ready());
            }
        }
        assert_eq!(
            self.receiver
                .check_replica_metadata_round(&self.round, &self.link.0)
                .is_ok(),
            live,
            "decoded metadata barrier disagrees with the original intake",
        );
        assert_eq!(io, (self.audit.reads.get(), self.audit.commits.get()));
        [
            present,
            self.acknowledged,
            i64::from(blocked),
            i64::from(live),
            self.change,
            i64::from(self.old.is_some()),
            i64::from(self.completed),
            i64::from(self.session_open),
            self.result,
            self.value,
            i64::try_from(self.audit.commits.get()).unwrap(),
        ]
    }
}

fn argument(value: i64, count: usize) -> usize {
    let value = usize::try_from(value).expect("negative metadata argument");
    assert!(value < count, "unknown metadata argument");
    value
}

#[test]
#[ignore = "requires TLC replica-metadata graph; run node verification/replica-metadata/check.mjs through mise"]
fn replays_tlc_replica_metadata_graph() {
    let path = std::env::var_os("NOOSALT_REPLICA_METADATA_TRACES")
        .expect("missing TLC replica-metadata trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let mut replay = Replay::new(fixtures, argument(trace[0].event[1], SCENARIOS));
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "metadata observation mismatch at line {}",
                step.line
            );
        }
    });
    assert!(
        counts.traces > SCENARIOS && counts.transitions > 0,
        "empty metadata replay"
    );
    println!(
        "Replayed {} TLC traces and {} replica-metadata transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
