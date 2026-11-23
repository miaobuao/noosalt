// Finite real-API replay. Four qualified originals occupy the four two-bit
// prefixes; proofs are immutable data, not transport or metadata credentials.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

use peer_workflows::{
    ReplicaInventoryInput, ReplicaInventoryRound, ReplicaInventoryStep, ReplicaMetadataSource,
};
use protocol_types::inventory::{
    InventoryCommitment, InventoryIndex, InventoryNode, InventoryPrefix, InventoryProof,
};
use protocol_types::replication::{ReplicaMetadataRequest, ReplicaMetadataResponse};
use replica_kernel::{
    ControlCheckpoint, ReplicaInvalidated, ReplicaInventoryChanged, ReplicaInventorySnapshot,
};

use super::*;

const SCENARIOS: usize = 8;

fn prefix(node: usize) -> InventoryPrefix {
    let (bits, depth) = match node {
        0 => (0, 0),
        1 | 2 => (u8::try_from(node - 1).unwrap() << 7, 1),
        3..=6 => (u8::try_from(node - 3).unwrap() << 6, 2),
        _ => panic!("unknown model inventory node"),
    };
    let mut key = [0; 32];
    key[0] = bits;
    InventoryPrefix::new(key, depth).unwrap()
}

fn copy_repository(repository: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    }
}

fn open(repository: &TestRepository) -> Session {
    ResourceSession::open(
        copy_repository(repository),
        STORE,
        store_key(),
        &mut Entropy(0xf3),
    )
    .unwrap()
}

fn inventory(receiver: &ResourceSession<impl Repository>, link: &Link) -> ReplicaInventorySnapshot {
    let kernel = receiver.kernel().unwrap();
    let view = kernel
        .open_replica_view(&link.1, &link.0, target(), &[])
        .unwrap();
    kernel
        .open_replica_inventory_snapshot(&view, &link.0, ResourceKind::File)
        .unwrap()
}

struct Fixtures {
    actors: [Actor; 2],
    sender: Session,
    facts: [SignedResourceFact; 5],
    bases: [TestRepository; 4],
    commitment: InventoryCommitment,
    proofs: [InventoryProof; 7],
}

impl Fixtures {
    fn new() -> Self {
        let actors = [Actor::new(10), Actor::new(30)];
        let (mut sender, receiver, empty, _) = sessions(&actors[0], &actors[1], |inner| inner);
        let root = (0..=u8::MAX)
            .map(|ordinal| file(sender.kernel().unwrap(), &actors[0], vec![], ordinal))
            .find(|fact| fact.id().object_id().as_bytes()[0] >> 6 == 0)
            .unwrap();
        let mut selected: [Option<SignedResourceFact>; 4] = [None, None, None, None];
        for ordinal in 0..=u8::MAX {
            let candidate = file(
                sender.kernel().unwrap(),
                &actors[0],
                vec![root.id()],
                ordinal,
            );
            let group = usize::from(candidate.id().object_id().as_bytes()[0] >> 6);
            selected[group].get_or_insert_with(|| candidate.original().clone());
            if selected.iter().all(Option::is_some) {
                break;
            }
        }
        let [extra, first, second, third] = selected.map(Option::unwrap);
        let facts = [root.original().clone(), first, second, third, extra];
        for fact in &facts[..4] {
            sender
                .retain_history_candidate(fact, &mut Entropy(0xa0))
                .unwrap();
        }
        let (sender, full) = snapshot(sender);
        let mut rooted = open(&empty);
        rooted
            .retain_history_candidate(&facts[0], &mut Entropy(0xa1))
            .unwrap();
        let mut superset = open(&full);
        superset
            .retain_history_candidate(&facts[4], &mut Entropy(0xa2))
            .unwrap();
        let (out, _) = connect(
            sender.kernel().unwrap(),
            &actors[0],
            receiver.kernel().unwrap(),
            &actors[1],
        );
        let snapshot = inventory(&sender, &out);
        let commitment = sender
            .kernel()
            .unwrap()
            .replica_inventory_commitment(&snapshot, &out.0)
            .unwrap();
        let proofs = std::array::from_fn(|node| {
            let proof = sender
                .kernel()
                .unwrap()
                .replica_inventory_probe(&snapshot, &out.0, prefix(node))
                .unwrap();
            match proof.node {
                InventoryNode::Branch { split, .. } => {
                    assert!(node < 3);
                    assert_eq!(split, prefix(node));
                }
                InventoryNode::Leaf(id) => assert_eq!(id, facts[node - 3].id()),
                InventoryNode::Empty => panic!("full fixture lost a subtree"),
            }
            proof
        });
        Self {
            actors,
            sender,
            facts,
            bases: [
                empty,
                rooted.into_repository(),
                full,
                superset.into_repository(),
            ],
            commitment,
            proofs,
        }
    }

    fn hint_mask(&self, facts: &CanonicalSet<FactId>) -> i64 {
        facts
            .as_slice()
            .iter()
            .map(|id| {
                let index = self.facts[..4]
                    .iter()
                    .position(|fact| fact.id() == *id)
                    .expect("unexpected inventory hint");
                1 << index
            })
            .sum()
    }
}

struct Replay {
    receiver: ResourceSession<AuditedRepository>,
    audit: Audit,
    link: Link,
    provider: Link,
    source: ReplicaMetadataSource,
    round: ReplicaInventoryRound,
    invalidated: ReplicaInvalidated,
    changed: ReplicaInventoryChanged,
    checkpoint: ControlCheckpoint,
    scenario: usize,
    live: bool,
    invalid: bool,
    arrived: bool,
    done: bool,
    result: i64,
    value: i64,
}

impl Replay {
    fn new(fixtures: &Fixtures, scenario: usize) -> Self {
        let base = match scenario {
            1 => 2,
            2 => 3,
            3 | 4 => 0,
            _ => 1,
        };
        let audit = Audit::default();
        let receiver = ResourceSession::open(
            AuditedRepository {
                inner: copy_repository(&fixtures.bases[base]),
                audit: audit.clone(),
            },
            STORE,
            store_key(),
            &mut Entropy(0xf4),
        )
        .unwrap();
        let (provider, link) = connect(
            fixtures.sender.kernel().unwrap(),
            &fixtures.actors[0],
            receiver.kernel().unwrap(),
            &fixtures.actors[1],
        );
        let source = source::open(&fixtures.sender, &provider, target(), ResourceKind::File);
        let ReplicaMetadataResponse::Commitment(remote) = source::exchange(
            &fixtures.sender,
            &source,
            &provider.0,
            ReplicaMetadataRequest::Commitment,
        ) else {
            panic!("source lost inventory commitment")
        };
        assert_eq!(remote, fixtures.commitment);
        let snapshot = inventory(&receiver, &link);
        let commitment = if scenario == 3 {
            InventoryIndex::new(fixtures.commitment.scope, CanonicalSet::new(vec![])).commitment()
        } else {
            remote
        };
        let local = receiver
            .kernel()
            .unwrap()
            .replica_inventory_commitment(&snapshot, &link.0)
            .unwrap();
        let done = local.root == commitment.root;
        let round = receiver
            .begin_replica_inventory(snapshot, &link.0, commitment)
            .unwrap();
        let invalidated = round.invalidated();
        let changed = round.changed();
        let checkpoint = receiver.kernel().unwrap().control_checkpoint();
        audit.reads.set(0);
        audit.commits.set(0);
        Self {
            receiver,
            audit,
            link,
            provider,
            source,
            round,
            invalidated,
            changed,
            checkpoint,
            scenario,
            live: true,
            invalid: false,
            arrived: false,
            done,
            result: -1,
            value: -1,
        }
    }

    fn apply(&mut self, fixtures: &Fixtures, event: [i64; 4]) {
        let before = (self.audit.reads.get(), self.audit.commits.get());
        self.value = -1;
        match event[0] {
            1 => match self
                .receiver
                .advance_replica_inventory(&mut self.round, &self.link.0)
            {
                Ok(ReplicaInventoryStep::Probe(wanted)) => {
                    self.result = 1;
                    self.value =
                        i64::try_from((0..7).find(|node| prefix(*node) == wanted).unwrap())
                            .unwrap();
                }
                Ok(ReplicaInventoryStep::Complete) => {
                    self.result = 4;
                    self.done = true;
                }
                Err(IntentError::Rule(RuleError::StaleGeneration)) => self.result = 7,
                other => panic!("unexpected inventory advance: {other:?}"),
            },
            2 => {
                let node = usize::try_from(event[2]).unwrap();
                let mut proof = if self.scenario == 3 {
                    InventoryIndex::new(fixtures.commitment.scope, CanonicalSet::new(vec![]))
                        .probe(prefix(node))
                } else {
                    let response = source::exchange(
                        &fixtures.sender,
                        &self.source,
                        &self.provider.0,
                        ReplicaMetadataRequest::Probe(prefix(node)),
                    );
                    let ReplicaMetadataResponse::Probe(proof) = response else {
                        panic!("source lost replay proof")
                    };
                    assert_eq!(proof, fixtures.proofs[node]);
                    proof
                };
                match event[1] {
                    0 => {}
                    1 => proof.node = InventoryNode::Empty,
                    2 => proof.prefix = prefix((node + 1) % 7),
                    _ => panic!("unknown inventory proof mutation"),
                }
                match self.receiver.supply_replica_inventory(
                    &mut self.round,
                    &self.link.0,
                    prefix(node),
                    &proof,
                ) {
                    Ok(ReplicaInventoryInput::Expanded) => {
                        self.result = 2;
                        self.value = i64::try_from(node).unwrap();
                    }
                    Ok(ReplicaInventoryInput::Duplicate) => {
                        self.result = 3;
                        self.value = i64::try_from(node).unwrap();
                    }
                    Err(IntentError::Decode(_)) | Err(IntentError::Rule(RuleError::WrongScope)) => {
                        self.result = 0
                    }
                    Err(IntentError::Rule(RuleError::StaleGeneration)) => self.result = 7,
                    other => panic!("unexpected inventory supply: {other:?}"),
                }
            }
            3 => match self
                .receiver
                .replica_inventory_difference(&self.round, &self.link.0)
            {
                Ok(Some(hints)) => {
                    self.result = 6;
                    self.value = fixtures.hint_mask(hints);
                }
                Ok(None) => self.result = 5,
                Err(IntentError::Rule(RuleError::StaleGeneration)) => self.result = 7,
                other => panic!("unexpected inventory result: {other:?}"),
            },
            4 => {
                assert_eq!(self.scenario, 5);
                self.link.1.close();
                self.live = false;
                self.result = 8;
            }
            5 => {
                assert_eq!(self.scenario, 6);
                self.receiver.recover(&mut Entropy(0xe0)).unwrap();
                self.invalid = true;
                self.result = 8;
            }
            6 => {
                assert_eq!(self.scenario, 7);
                self.receiver
                    .retain_history_candidate(&fixtures.facts[1], &mut Entropy(0xa3))
                    .unwrap();
                self.arrived = true;
                self.result = 8;
            }
            _ => panic!("unknown inventory replay action"),
        }
        if event[0] <= 4 {
            assert_eq!(
                (self.audit.reads.get(), self.audit.commits.get()),
                before,
                "inventory operation performed material IO or a durable write"
            );
        }
    }

    fn observation(&mut self, fixtures: &Fixtures) -> [i64; 11] {
        let kernel = self.receiver.kernel().unwrap();
        let io = (self.audit.reads.get(), self.audit.commits.get());
        assert_eq!(
            Pin::new(&mut self.invalidated)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready(),
            !self.live || self.invalid,
        );
        assert_eq!(
            Pin::new(&mut self.changed)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready(),
            !self.live || self.invalid || self.arrived,
            "local arrival must wake re-comparison without invalidating the fixed set",
        );
        assert_eq!(
            self.receiver
                .check_replica_inventory_round(&self.round, &self.link.0)
                .is_ok(),
            self.live && !self.invalid,
            "decoded inventory barrier disagrees with the original snapshot",
        );
        assert_eq!(io, (self.audit.reads.get(), self.audit.commits.get()));
        assert_eq!(kernel.control_checkpoint(), self.checkpoint);
        assert!(
            fixtures
                .facts
                .iter()
                .all(|fact| !kernel.authority(DOMAIN).unwrap().is_confirmed(fact.id()))
        );
        let hints = match self
            .receiver
            .replica_inventory_difference(&self.round, &self.link.0)
        {
            Ok(Some(hints)) => {
                assert!(self.done);
                fixtures.hint_mask(hints)
            }
            Ok(None) => {
                assert!(!self.done);
                -1
            }
            Err(IntentError::Rule(RuleError::StaleGeneration)) if !self.live || self.invalid => -1,
            other => panic!("unexpected inventory observation: {other:?}"),
        };
        [
            i64::from(self.live),
            i64::from(self.invalid),
            i64::from(self.arrived),
            i64::from(self.done),
            hints,
            i64::try_from(kernel.retained_fact_count()).unwrap(),
            0,
            0,
            self.result,
            self.value,
            0,
        ]
    }
}

#[test]
#[ignore = "requires TLC replica-inventory graph; run node verification/replica-inventory/check.mjs through mise"]
fn replays_tlc_replica_inventory_graph() {
    let path = std::env::var_os("NOOSALT_REPLICA_INVENTORY_TRACES")
        .expect("missing TLC inventory trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let scenario = usize::try_from(trace[0].event[1]).unwrap();
        assert!(scenario < SCENARIOS);
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            let before = (replay.audit.reads.get(), replay.audit.commits.get());
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "inventory observation mismatch at line {}",
                step.line
            );
            assert_eq!(
                (replay.audit.reads.get(), replay.audit.commits.get()),
                before
            );
        }
    });
    assert!(
        counts.traces > SCENARIOS && counts.transitions > 0,
        "empty TLC inventory replay"
    );
    println!(
        "Replayed {} TLC traces and {} replica-inventory transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
