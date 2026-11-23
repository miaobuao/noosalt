use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use peer_workflows::{ReplicaBodyTransfer, ReplicaBodyWait};

use super::*;

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct Notification {
    wait: ReplicaBodyWait,
    wakes: Arc<WakeCount>,
}

impl Notification {
    fn poll(&mut self) -> Poll<()> {
        let waker = Waker::from(self.wakes.clone());
        Pin::new(&mut self.wait).poll(&mut Context::from_waker(&waker))
    }
}

struct Replay<'a> {
    receiver: Receiver,
    other: Link,
    _other_source: Link,
    rounds: [Option<ReplicaBodyRound<'a>>; 2],
    transfers: [Option<ReplicaBodyTransfer>; 2],
    notifications: [Option<Notification>; 2],
    changed: bool,
    result: i64,
    value: i64,
}

impl<'a> Replay<'a> {
    fn new(fixtures: &'a Fixtures) -> Self {
        let mut receiver = Receiver::new(fixtures);
        let (other_source, other) = connect(
            fixtures.sender.kernel().unwrap(),
            &fixtures.actors[0],
            receiver.session.kernel().unwrap(),
            &fixtures.actors[1],
        );
        let rounds = std::array::from_fn(|consumer| {
            let (connection, device) = if consumer == 0 {
                (&receiver.connection, &*receiver.device.borrow())
            } else {
                (&other.0, &other.1)
            };
            let kernel = receiver.session.kernel().unwrap();
            let intake = kernel
                .open_replica_intake(device, connection, target())
                .unwrap();
            let intake = kernel
                .open_replica_file_intake(intake, connection, fixtures.versions[0], &[])
                .unwrap();
            let mut round = receiver
                .session
                .begin_replica_body(
                    &mut receiver.objects,
                    intake,
                    connection,
                    &fixtures.key,
                    ReplicaBodySelection::Full,
                )
                .unwrap();
            assert_eq!(
                receiver.session.advance_replica_body(
                    &mut receiver.objects,
                    connection,
                    &mut round,
                    &mut NoEntropy
                ),
                Ok(ReplicaBodyFetchStep::Fetch(fixtures.bodies[0].root.id()))
            );
            Some(round)
        });
        Self {
            receiver,
            other,
            _other_source: other_source,
            rounds,
            transfers: [None, None],
            notifications: [None, None],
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
        self.value = i64::try_from(consumer).unwrap();
        match action {
            1 => {
                let connection = if consumer == 0 {
                    &self.receiver.connection
                } else {
                    &self.other.0
                };
                let substituted = if consumer == 0 {
                    &self.other.0
                } else {
                    &self.receiver.connection
                };
                assert!(
                    matches!(
                        self.receiver.session.claim_replica_body_transfer(
                            substituted,
                            self.rounds[consumer].as_ref().unwrap()
                        ),
                        Err(IntentError::Rule(RuleError::StaleGeneration))
                    ),
                    "shared demand must not qualify a different source connection"
                );
                match self.receiver.session.claim_replica_body_transfer(
                    connection,
                    self.rounds[consumer].as_ref().unwrap(),
                ) {
                    Ok(Some(transfer)) => {
                        assert!(self.transfers[consumer].is_none());
                        self.transfers[consumer] = Some(transfer);
                        self.result = 1;
                    }
                    Ok(None) => {
                        let wait = self
                            .receiver
                            .session
                            .wait_replica_body_transfer(
                                connection,
                                self.rounds[consumer].as_ref().unwrap(),
                            )
                            .unwrap();
                        let mut notification = Notification {
                            wait,
                            wakes: Arc::default(),
                        };
                        assert!(notification.poll().is_pending());
                        self.notifications[consumer] = Some(notification);
                        self.result = 2;
                    }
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
        // Passive notifications observe every original graph edge. They add
        // no consumer/transfer and must not bypass original requalification.
        let notified = action == 3 || action == 4 || self.rounds.iter().all(Option::is_none);
        for notification in &mut self.notifications {
            if let Some(wait) = notification {
                assert_eq!(
                    wait.poll().is_ready(),
                    notified,
                    "shared-work notification disagrees with release/invalidation",
                );
                assert_eq!(wait.wakes.0.load(Ordering::Relaxed), usize::from(notified));
                if notified {
                    *notification = None;
                }
            }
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
