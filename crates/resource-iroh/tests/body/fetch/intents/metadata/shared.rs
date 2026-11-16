use std::sync::Arc;

use resource_iroh::{FileFetchAttempts, FileFetchEvent, FileFetchTurn, FileFetchWaits};
use resource_service::IntentError;

use super::*;

#[tokio::test]
async fn shared_attempts_recheck_hints_and_release_connections_on_original_invalidation() {
    deadline(async {
        for before_poll in [true, false] {
            let pair = Pair::new().await;
            let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
            let fact = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                .unwrap();
            let handle = local(&receiver, &pair.actors[1]);
            let scope = scope(fact.id(), ReplicaBodySelection::Full);
            request(&mut receiver, &handle, FETCH, &scope);
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = authenticate(
                [a, b],
                &pair.actors,
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;
            let connection = Arc::new(b);
            let observed = Arc::downgrade(&connection);
            let attempts = FileFetchAttempts::new(&handle);
            let key = index();
            let other = local(&receiver, &pair.actors[0]);
            request(&mut receiver, &other, FETCH, &scope);
            assert!(matches!(
                connection.begin_file_fetch(&receiver, &other, FETCH, &key, RESPONSE_BUDGET),
                Err(TransportError::Rule(RuleError::WrongSubject))
            ));
            assert!(matches!(
                FileFetchTurn {
                    id: FETCH,
                    connection: connection.clone(),
                }
                .begin(&receiver, &other, &key, RESPONSE_BUDGET),
                Err(TransportError::Rule(RuleError::WrongSubject))
            ));
            assert_eq!(
                receiver.file_fetch_status(&other, FETCH).unwrap().phase,
                FileFetchPhase::Pending
            );
            let cancelled = FileFetchId::from_bytes([0x92; 32]);
            request(&mut receiver, &handle, cancelled, &scope);
            let stale = FileFetchTurn {
                id: cancelled,
                connection: connection.clone(),
            };
            receiver
                .cancel_file_fetch(&handle, cancelled, &mut Entropy(0x7c))
                .unwrap();
            assert!(matches!(
                stale.begin(&receiver, &handle, &key, RESPONSE_BUDGET),
                Err(TransportError::Service(IntentError::InvalidFileFetch))
            ));
            // Rejected starts must release admission as well as the owner.
            for _ in 0..2 {
                assert!(matches!(
                    attempts.begin(
                        turn(cancelled, &connection),
                        &receiver,
                        &key,
                        RESPONSE_BUDGET,
                    ),
                    Err(TransportError::Service(IntentError::InvalidFileFetch))
                ));
            }
            let mut fetch = attempts
                .begin(turn(FETCH, &connection), &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .unwrap();
            assert!(
                attempts
                    .begin(turn(FETCH, &connection), &receiver, &key, RESPONSE_BUDGET,)
                    .unwrap()
                    .is_none()
            );
            drop(connection);
            let mut objects = Objects::default();
            let server = if before_poll {
                None
            } else {
                let (opened, incoming) = tokio::join!(fetch.exchange(), a.accept_resource());
                fetch = opened.unwrap();
                let ResourceIncoming::Metadata(incoming) = incoming.unwrap() else {
                    panic!("expected metadata");
                };
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut objects, &[], &mut NoEntropy)
                        .unwrap(),
                    FileFetchProgress::Progressed
                );
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut objects, &[], &mut NoEntropy)
                        .unwrap(),
                    FileFetchProgress::NeedsNetwork
                );
                Some(incoming.qualify(&sender, &[]).unwrap())
            };
            let mut waits = FileFetchWaits::new();
            waits.exchange(fetch);
            let mut waiting = Box::pin(waits.next());
            let unanswered = if let Some(server) = server {
                Some(tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut waiting => panic!("the source has not replied"),
                })
            } else {
                None
            };
            assert!(observed.upgrade().is_some());
            receiver.lock().unwrap();
            let retained = observed.upgrade().unwrap();
            let ready = waiting.await.unwrap();
            assert_eq!(ready.id, FETCH);
            assert!(std::ptr::eq(ready.connection(), &*retained));
            assert!(matches!(
                ready.into_result(),
                Err(TransportError::Rule(RuleError::StaleGeneration))
            ));
            assert!(waits.is_empty());
            assert!(waits.next().await.is_none());
            // An errored wait has released the slot: a fresh start reaches
            // the original stale-handle check instead of being deduplicated.
            assert!(matches!(
                attempts.begin(turn(FETCH, &retained), &receiver, &key, RESPONSE_BUDGET),
                Err(TransportError::Service(IntentError::Rule(
                    RuleError::Locked
                )))
            ));
            drop(retained);
            assert!(observed.upgrade().is_none());
            assert_eq!(
                (objects.recoveries, objects.reads.get(), objects.bytes.len()),
                (0, 0, 0)
            );
            receiver
                .unlock(pair.actors[1].subject, &pair.actors[1].device)
                .unwrap();
            let handle = local(&receiver, &pair.actors[1]);
            assert_eq!(
                receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                FileFetchPhase::Pending
            );
            drop(unanswered);
            drop(a);
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}

fn turn(id: FileFetchId, connection: &Arc<DeviceConnection>) -> FileFetchTurn {
    FileFetchTurn {
        id,
        connection: connection.clone(),
    }
}

#[tokio::test]
async fn attempt_admission_distinguishes_wishes_and_exact_connections_and_releases_on_drop() {
    deadline(async {
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(
            file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1).id(),
            ReplicaBodySelection::Full,
        );
        let other = FileFetchId::from_bytes([0x93; 32]);
        for id in [FETCH, other] {
            request(&mut receiver, &handle, id, &scope);
        }
        let attempts = FileFetchAttempts::new(&handle);
        let key = index();
        let mut remotes = Vec::new();
        let mut connections = Vec::new();
        let mut watchers = Vec::new();
        for _ in 0..2 {
            let [(a, wa), (b, wb)] = pair.connect().await;
            watchers.extend([tokio::spawn(wa), tokio::spawn(wb)]);
            let [a, b] = authenticate(
                [a, b],
                &pair.actors,
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;
            remotes.push(a);
            connections.push(Arc::new(b));
        }
        let begin = |id, connection: &Arc<DeviceConnection>| {
            attempts
                .begin(turn(id, connection), &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
        };
        let first = begin(FETCH, &connections[0]).unwrap();
        assert!(begin(FETCH, &connections[0]).is_none());
        let another_wish = begin(other, &connections[0]).unwrap();
        // A replacement connection to the same endpoint is a distinct owner.
        let replacement = begin(FETCH, &connections[1]).unwrap();
        assert!(begin(FETCH, &connections[1]).is_none());
        let mut waits = FileFetchWaits::new();
        waits.exchange(first);
        waits.resume(another_wish);
        waits.exchange(replacement);
        assert_eq!(waits.len(), 3);
        // Cancellation before first poll drops original owners immediately,
        // while a new connection to the same endpoint keeps its own slot.
        assert_eq!(waits.cancel_connection(&connections[0]), 2);
        assert_eq!(waits.len(), 1);
        assert_eq!(waits.cancel_connection(&connections[0]), 0);
        let retry = begin(FETCH, &connections[0]).unwrap();
        drop(begin(other, &connections[0]).unwrap());
        assert!(begin(FETCH, &connections[1]).is_none());
        let (ready, incoming) = tokio::join!(waits.next(), remotes[1].accept_resource());
        let ready = ready.unwrap();
        assert_eq!(ready.id, FETCH);
        assert!(std::ptr::eq(ready.connection(), &*connections[1]));
        let replacement = ready.into_result().unwrap();
        drop(incoming.unwrap());
        assert!(waits.is_empty());
        waits.resume(replacement);
        assert_eq!(waits.cancel(FETCH), 1);
        assert!(waits.is_empty());
        assert_eq!(waits.cancel(FETCH), 0);
        assert!(waits.next().await.is_none());
        drop(retry);
        // Wrong-phase shared waits fail immediately, making network and local
        // readiness simultaneous without timing or a second remote exchange.
        // Keep both local owners ready to check alternation in both directions.
        let mut mixed = FileFetchWaits::new();
        for connection in &connections {
            mixed.wait_for_shared(begin(FETCH, connection).unwrap());
            mixed.resume(begin(other, connection).unwrap());
        }
        let mut local = 0;
        for expected in [FETCH, other, FETCH, other] {
            let ready = mixed.next().await.unwrap();
            assert_eq!(ready.id, expected);
            if expected == FETCH {
                assert!(matches!(
                    ready.into_result(),
                    Err(TransportError::WrongProtocol)
                ));
            } else {
                assert!(std::ptr::eq(ready.connection(), &*connections[local]));
                local += 1;
                mixed.resume(ready.into_result().unwrap());
            }
        }
        for connection in &connections {
            let ready = mixed.next().await.unwrap();
            assert_eq!(ready.id, other);
            assert!(std::ptr::eq(ready.connection(), &**connection));
            mixed.resume(ready.into_result().unwrap());
        }
        assert_eq!(mixed.len(), 2);
        assert_eq!(mixed.cancel(other), 2);
        assert!(mixed.is_empty());
        assert!(mixed.next().await.is_none());
        for before_poll in [true, false] {
            let mut delayed = FileFetchWaits::new();
            let mut timers = Vec::new();
            for connection in &connections {
                let (timer, wake) = tokio::sync::oneshot::channel::<()>();
                timers.push(timer);
                delayed.resume_after(begin(FETCH, connection).unwrap(), async move {
                    wake.await.unwrap();
                });
                assert!(begin(FETCH, connection).is_none());
            }
            assert_eq!(delayed.len(), 2);
            if before_poll {
                assert_eq!(delayed.cancel_connection(&connections[0]), 1);
                assert!(timers.remove(0).is_closed());
                let (timer, wake) = tokio::sync::oneshot::channel::<()>();
                timers.insert(0, timer);
                delayed.resume_after(begin(FETCH, &connections[0]).unwrap(), async move {
                    wake.await.unwrap();
                });
            }
            // A paused pair blocks neither another wish nor a replacement
            // connection's independently completed timer.
            delayed.resume(begin(other, &connections[0]).unwrap());
            let ready = delayed.next().await.unwrap();
            assert_eq!(ready.id, other);
            drop(ready.into_result().unwrap());
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            if !before_poll {
                assert!(
                    pin!(delayed.next())
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
            }
            let first = timers.remove(0);
            let before = wakes.count();
            timers.pop().unwrap().send(()).unwrap();
            if !before_poll {
                assert!(wakes.count() > before);
            }
            let ready = delayed.next().await.unwrap();
            assert_eq!(ready.id, FETCH);
            assert!(std::ptr::eq(ready.connection(), &*connections[1]));
            drop(ready.into_result().unwrap());
            assert!(begin(FETCH, &connections[0]).is_none());
            drop(begin(FETCH, &connections[1]).unwrap());
            assert_eq!(delayed.len(), 1);
            assert_eq!(delayed.cancel_connection(&connections[1]), 0);
            assert_eq!(delayed.cancel(FETCH), 1);
            assert!(first.is_closed());
            assert!(delayed.is_empty());
            assert!(delayed.next().await.is_none());
            drop(begin(FETCH, &connections[0]).unwrap());
        }
        let retry = begin(FETCH, &connections[0]).unwrap();
        let observed = Arc::downgrade(&connections[0]);
        drop(attempts);
        drop(connections);
        assert!(observed.upgrade().is_some());
        let (timer, wake) = tokio::sync::oneshot::channel::<()>();
        waits.resume_after(retry, async move {
            wake.await.unwrap();
        });
        drop(waits);
        assert!(timer.is_closed());
        assert!(observed.upgrade().is_none());
        drop(remotes);
        for watcher in watchers {
            watcher.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn delayed_attempt_wakeup_cannot_restore_a_cancelled_wish_or_locked_session() {
    deadline(async {
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(
            file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1).id(),
            ReplicaBodySelection::Full,
        );
        let other = FileFetchId::from_bytes([0x98; 32]);
        for id in [FETCH, other] {
            request(&mut receiver, &handle, id, &scope);
        }
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let connection = Arc::new(b);
        let attempts = FileFetchAttempts::new(&handle);
        let key = index();
        let mut waits = FileFetchWaits::new();
        let mut objects = Objects::default();
        for id in [FETCH, other] {
            let attempt = attempts
                .begin(turn(id, &connection), &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .unwrap();
            let (timer, wake) = tokio::sync::oneshot::channel::<()>();
            waits.resume_after(attempt, async move {
                wake.await.unwrap();
            });
            assert!(
                pin!(waits.next())
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            if id == FETCH {
                receiver
                    .cancel_file_fetch(&handle, id, &mut Entropy(0x7d))
                    .unwrap();
            } else {
                receiver.lock().unwrap();
                assert!(matches!(
                    waits.cancel_finished(&receiver, &handle),
                    Err(IntentError::Rule(RuleError::Locked))
                ));
                assert_eq!(waits.len(), 1);
                assert!(!timer.is_closed());
            }
            timer.send(()).unwrap();
            let ready = waits.next().await.unwrap();
            if id == FETCH {
                let mut attempt = ready.into_result().unwrap();
                assert!(matches!(
                    attempt.advance(&mut receiver, &mut objects, &[], &mut NoEntropy),
                    Err(TransportError::Service(IntentError::InvalidFileFetch))
                ));
            } else {
                assert!(matches!(
                    ready.into_result(),
                    Err(TransportError::Rule(RuleError::StaleGeneration))
                ));
            }
            assert!(waits.is_empty());
        }
        assert_eq!(
            (objects.recoveries, objects.reads.get(), objects.bytes.len()),
            (0, 0, 0)
        );
        drop((waits, attempts, connection, a));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn wish_change_cleanup_releases_only_ended_local_and_delayed_owners() {
    deadline(async {
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(
            file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1).id(),
            ReplicaBodySelection::Full,
        );
        let cancelled_local = FileFetchId::from_bytes([0x99; 32]);
        let pending = FileFetchId::from_bytes([0x9a; 32]);
        for id in [FETCH, cancelled_local, pending] {
            request(&mut receiver, &handle, id, &scope);
        }
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let connection = Arc::new(b);
        let attempts = FileFetchAttempts::new(&handle);
        let key = index();
        let mut waits = FileFetchWaits::new();
        let begin = |id| {
            attempts
                .begin(turn(id, &connection), &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .unwrap()
        };
        waits.resume(begin(cancelled_local));
        let mut timers = Vec::new();
        for id in [FETCH, pending] {
            let (timer, wake) = tokio::sync::oneshot::channel::<()>();
            waits.resume_after(begin(id), async move {
                wake.await.unwrap();
            });
            timers.push(timer);
        }
        // Independently opened owners may share a wish without using this
        // admission index. Cleanup must inspect a wish once and drop every
        // ended owner, while preserving all pending owners and their timers.
        for id in [FETCH, pending] {
            let attempt = turn(id, &connection)
                .begin(&receiver, &handle, &key, RESPONSE_BUDGET)
                .unwrap();
            let (timer, wake) = tokio::sync::oneshot::channel::<()>();
            waits.resume_after(attempt, async move {
                wake.await.unwrap();
            });
            timers.push(timer);
        }
        assert_eq!(waits.cancel_finished(&receiver, &handle).unwrap(), 0);
        assert_eq!(waits.len(), 5);
        assert!(timers.iter().all(|timer| !timer.is_closed()));
        let mut changed = receiver.file_fetch_changed(&handle).unwrap();
        let FileFetchEvent::Ready(ready) = waits.next_or_changed(&mut changed).await else {
            panic!("moving owners must not notify private-wish observers");
        };
        assert_eq!(ready.id, cancelled_local);
        waits.resume(ready.into_result().unwrap());
        for id in [FETCH, cancelled_local] {
            receiver
                .cancel_file_fetch(&handle, id, &mut Entropy(0x7e))
                .unwrap();
        }
        // A notification wins over a simultaneously runnable local owner.
        assert!(matches!(
            waits.next_or_changed(&mut changed).await,
            FileFetchEvent::Changed
        ));
        assert_eq!(waits.len(), 5);
        let mut changed = receiver.file_fetch_changed(&handle).unwrap();
        assert_eq!(waits.cancel_finished(&receiver, &handle).unwrap(), 3);
        assert_eq!(waits.len(), 2);
        assert!(timers[0].is_closed());
        assert!(!timers[1].is_closed());
        assert!(timers[2].is_closed());
        assert!(!timers[3].is_closed());
        assert_eq!(waits.cancel_finished(&receiver, &handle).unwrap(), 0);
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(
            pin!(waits.next_or_changed(&mut changed))
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(!timers[1].is_closed());
        assert_eq!(waits.len(), 2);
        assert!(
            attempts
                .begin(turn(pending, &connection), &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .is_none()
        );
        // Released admission reaches original validation rather than returning None.
        for id in [FETCH, cancelled_local] {
            assert!(matches!(
                attempts.begin(turn(id, &connection), &receiver, &key, RESPONSE_BUDGET),
                Err(TransportError::Service(IntentError::InvalidFileFetch))
            ));
        }
        assert_eq!(waits.cancel(pending), 2);
        assert!(timers[1].is_closed());
        assert!(timers[3].is_closed());
        assert!(
            pin!(waits.next_or_changed(&mut changed))
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let before = wakes.count();
        request(
            &mut receiver,
            &handle,
            FileFetchId::from_bytes([0x9b; 32]),
            &scope,
        );
        assert!(wakes.count() > before);
        assert!(matches!(
            waits.next_or_changed(&mut changed).await,
            FileFetchEvent::Changed
        ));
        drop((waits, attempts, connection, a));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
