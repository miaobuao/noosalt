use resource_service::ReplicaBodyTransfer;

use super::*;

struct Replay<'a> {
    receiver: Receiver,
    rounds: [Option<ReplicaBodyRound<'a>>; 2],
    transfers: [Option<ReplicaBodyTransfer>; 2],
    changed: bool,
    result: i64,
    value: i64,
}

impl<'a> Replay<'a> {
    fn new(fixtures: &'a Fixtures) -> Self {
        let mut receiver = Receiver::new(fixtures);
        let rounds = std::array::from_fn(|_| {
            let mut round = receiver.round(fixtures, false);
            assert_eq!(
                receiver.advance(&mut round, &mut NoEntropy),
                Ok(ReplicaBodyFetchStep::Fetch(fixtures.bodies[0].root.id()))
            );
            Some(round)
        });
        Self {
            receiver,
            rounds,
            transfers: [None, None],
            changed: false,
            result: -1,
            value: -1,
        }
    }

    fn needed(&self) -> i64 {
        self.transfers
            .iter()
            .enumerate()
            .map(|(index, transfer)| {
                i64::from(
                    transfer
                        .as_ref()
                        .is_some_and(ReplicaBodyTransfer::is_needed),
                ) << index
            })
            .sum()
    }

    fn observation(&self) -> [i64; 6] {
        [
            mask(&self.rounds),
            mask(&self.transfers),
            i64::from(self.changed),
            self.needed(),
            self.result,
            self.value,
        ]
    }

    fn apply(&mut self, event: [i64; 4]) {
        let [action, consumer, kind, extra] = event;
        assert_eq!(extra, 0);
        let consumer = usize::try_from(consumer).unwrap();
        assert!(consumer < if [1, 2, 3].contains(&action) { 2 } else { 1 });
        assert!(kind >= 0 && kind < if action == 2 { 2 } else { 1 });
        let audit = self.receiver.audit.clone();
        let before = (
            audit.reads.get(),
            audit.commits.get(),
            self.receiver.objects.inner.reads.get(),
            self.receiver.objects.inner.inner.publications.get(),
            self.receiver.session.retention().unwrap().generation(),
        );
        self.value = consumer as i64;
        match action {
            1 => {
                match self.receiver.session.claim_replica_body_transfer(
                    &self.receiver.connection,
                    self.rounds[consumer].as_ref().unwrap(),
                ) {
                    Ok(Some(transfer)) => {
                        assert!(self.transfers[consumer].is_none());
                        self.transfers[consumer] = Some(transfer);
                        self.result = 1;
                    }
                    Ok(None) => self.result = 2,
                    Err(IntentError::Rule(RuleError::StaleGeneration)) => self.result = 0,
                    Err(error) => panic!("unexpected demand replay failure: {error:?}"),
                }
            }
            2 => {
                let round = self.rounds[consumer].take().unwrap();
                if kind == 0 {
                    self.receiver
                        .session
                        .cancel_replica_body_fetch(round)
                        .unwrap();
                } else {
                    drop(round);
                }
                self.result = 3;
            }
            3 => {
                drop(self.transfers[consumer].take().unwrap());
                self.result = 3;
            }
            4 => {
                assert!(!self.changed);
                self.receiver.session.recover(&mut Entropy(0xc0)).unwrap();
                self.changed = true;
                self.result = 3;
                self.value = -1;
            }
            5 => {
                self.result = 3;
                self.value = self.needed();
            }
            _ => panic!("unknown demand replay action"),
        }
        if action != 4 {
            assert_eq!(
                (
                    audit.reads.get(),
                    audit.commits.get(),
                    self.receiver.objects.inner.reads.get(),
                    self.receiver.objects.inner.inner.publications.get(),
                    self.receiver.session.retention().unwrap().generation()
                ),
                before,
                "coordination changed IO, retention or persistence"
            );
        }
    }
}

fn mask<T>(values: &[Option<T>; 2]) -> i64 {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| i64::from(value.is_some()) << index)
        .sum()
}

#[test]
#[ignore = "requires TLC demand graph; run node verification/replica-demand/check.mjs through mise"]
fn replays_tlc_replica_demand_graph() {
    let path = std::env::var_os("NOOSALT_REPLICA_DEMAND_TRACES").expect("missing demand graph");
    let counts = trace_replay::replay::<_, 6>(path, Fixtures::new, |fixtures, trace| {
        let mut replay = Replay::new(fixtures);
        for (index, step) in trace.iter().enumerate() {
            if index == 0 {
                assert_eq!(step.event, [0, 0, 0, 0]);
            } else {
                replay.apply(step.event);
            }
            assert_eq!(
                replay.observation(),
                step.observation,
                "demand mismatch at line {}",
                step.line
            );
        }
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} replica-demand transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
