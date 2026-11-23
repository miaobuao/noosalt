use std::pin::Pin;
use std::sync::Arc;

use peer_transport::{FileFetchAttempts, FileFetchEvent, FileFetchTurn};

use super::*;

struct World {
    pair: Pair,
    _sender: Session,
    _remote: DeviceConnection,
    _watchers: [tokio::task::JoinHandle<()>; 2],
    receiver: Session,
    source: Arc<DeviceConnection>,
    trace: u64,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (pair, sender, receiver, remote, source, watchers) =
            runtime.block_on(deadline(async {
                let pair = Pair::new().await;
                let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
                let (receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
                let [(a, wa), (b, wb)] = pair.connect().await;
                let watchers = [tokio::spawn(wa), tokio::spawn(wb)];
                let [a, b] = authenticate(
                    [a, b],
                    &pair.actors,
                    [sender.kernel().unwrap(), receiver.kernel().unwrap()],
                )
                .await;
                (pair, sender, receiver, a, Arc::new(b), watchers)
            }));
        Self {
            pair,
            _sender: sender,
            _remote: remote,
            _watchers: watchers,
            receiver,
            source,
            trace: 0,
            runtime,
        }
    }

    fn check(&mut self, trace: &[crate::trace_replay::Step<8>]) {
        // Reuse the authenticated connection, but reconstruct runtime owners
        // and the original private wish independently for every full trace.
        self.runtime.block_on(tokio::task::yield_now());
        let mut bytes = [0xc2; 32];
        bytes[..8].copy_from_slice(&self.trace.to_le_bytes());
        self.trace = self.trace.checked_add(1).unwrap();
        let id = FileFetchId::from_bytes(bytes);
        let handle = local(&self.receiver, &self.pair.actors[1]);
        request(
            &mut self.receiver,
            &handle,
            id,
            &scope(
                FactId::from_object_id(ObjectId::from_bytes([0xb1; 32])),
                ReplicaBodySelection::Full,
            ),
        );
        let key = index();
        let attempts = FileFetchAttempts::new(&handle);
        let mut waits = FileFetchWaits::new();
        let mut changed = self.receiver.file_fetch_changed(&handle).unwrap();
        let mut timer: Option<tokio::sync::oneshot::Sender<()>> = None;
        let mut owner = 0;
        let mut result = -1;
        for (position, step) in trace.iter().enumerate() {
            let [action, mode, extra, other] = step.event;
            assert_eq!((extra, other), (0, 0));
            if position == 0 {
                assert_eq!(step.event, [0, 0, 0, 0]);
            } else {
                assert!((1..=8).contains(&action));
                assert!((0..if action == 1 { 2 } else { 1 }).contains(&mode));
                result = match action {
                    1 => match attempts.begin(
                        FileFetchTurn {
                            id,
                            connection: self.source.clone(),
                        },
                        &self.receiver,
                        &key,
                        RESPONSE_BUDGET,
                    ) {
                        Ok(Some(attempt)) => {
                            assert_eq!(owner, 0);
                            if mode == 0 {
                                waits.resume(attempt);
                                owner = 1;
                            } else {
                                let (send, wake) = tokio::sync::oneshot::channel::<()>();
                                timer = Some(send);
                                waits.resume_after(attempt, async move {
                                    wake.await.unwrap();
                                });
                                owner = 2;
                            }
                            1
                        }
                        Ok(None) => 0,
                        Err(TransportError::Service(IntentError::InvalidFileFetch)) => -1,
                        Err(error) => panic!("unexpected admission failure: {error:?}"),
                    },
                    2 => {
                        if owner == 2 {
                            timer.take().unwrap().send(()).unwrap();
                            owner = 3;
                            1
                        } else {
                            assert!(timer.is_none());
                            0
                        }
                    }
                    3 => {
                        self.receiver
                            .cancel_file_fetch(&handle, id, &mut Entropy(0x7e))
                            .unwrap();
                        1
                    }
                    4 => {
                        changed = self.receiver.file_fetch_changed(&handle).unwrap();
                        1
                    }
                    5 | 7 => {
                        let removed = if action == 5 {
                            waits.cancel_finished(&self.receiver, &handle).unwrap()
                        } else {
                            waits.cancel(id)
                        };
                        if removed != 0 {
                            assert_eq!(removed, 1);
                            if let Some(send) = timer.take() {
                                assert!(send.is_closed());
                            }
                            owner = 0;
                        }
                        i64::try_from(removed).unwrap()
                    }
                    6 | 8 => {
                        let observed = pin!(waits.next_or_changed(&mut changed))
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()));
                        if action == 8 {
                            assert!(observed.is_pending());
                        }
                        match observed {
                            Poll::Pending => 0,
                            Poll::Ready(FileFetchEvent::Changed) => 2,
                            Poll::Ready(FileFetchEvent::Ready(ready)) => {
                                assert_eq!(ready.id, id);
                                assert!(std::ptr::eq(ready.connection(), &*self.source));
                                waits.resume(ready.into_result().unwrap());
                                owner = 1;
                                1
                            }
                        }
                    }
                    _ => unreachable!(),
                };
            }
            let phase = match self.receiver.file_fetch_status(&handle, id).unwrap().phase {
                FileFetchPhase::Pending => 1,
                FileFetchPhase::Cancelled => 2,
                FileFetchPhase::Acquired => panic!("readiness acquired a private wish"),
            };
            let notified = i64::from(
                Pin::new(&mut changed)
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready(),
            );
            // Probe the original admission API, including cancelled wishes:
            // an occupied pair skips before service validation, a released
            // pair reaches validation or returns a fresh owner to drop.
            let admitted = match attempts.begin(
                FileFetchTurn {
                    id,
                    connection: self.source.clone(),
                },
                &self.receiver,
                &key,
                RESPONSE_BUDGET,
            ) {
                Ok(None) => 1,
                Ok(Some(attempt)) => {
                    assert_eq!(phase, 1);
                    drop(attempt);
                    0
                }
                Err(TransportError::Service(IntentError::InvalidFileFetch)) => {
                    assert_eq!(phase, 2);
                    0
                }
                Err(error) => panic!("unexpected admission probe failure: {error:?}"),
            };
            assert_eq!(
                [
                    phase,
                    owner,
                    notified,
                    result,
                    i64::try_from(waits.len()).unwrap(),
                    admitted,
                    i64::from(timer.as_ref().is_some_and(|send| !send.is_closed())),
                    0,
                ],
                step.observation,
                "fetch-events mismatch at line {}",
                step.line
            );
        }
        drop((waits, attempts, changed));
        if let Some(send) = timer {
            assert!(send.is_closed());
        }
        self.receiver
            .cancel_file_fetch(&handle, id, &mut Entropy(0x7e))
            .unwrap();
        assert_eq!(self.receiver.pending_file_fetch_count(&handle).unwrap(), 0);
    }
}

#[test]
#[ignore = "requires TLC event graph; run node verification/fetch-events/check.mjs through mise"]
fn replays_tlc_fetch_events_graph() {
    let path = std::env::var_os("NOOSALT_FETCH_EVENTS_TRACES").expect("missing event graph");
    let counts = crate::trace_replay::replay(path, World::new, World::check);
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} fetch-events transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}

#[path = "events/driver.rs"]
mod driver;
