use std::sync::Arc;

use resource_iroh::{
    DeviceSourceQueue, FileFetchAttempts, FileFetchEvent, FileFetchOutcome, FileFetchSchedule,
    FileFetchTurn, FileFetchWaits,
};

use super::*;

#[tokio::test]
async fn an_event_driven_host_wakes_for_a_new_wish_while_another_source_waits() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"multiplex\0the original encrypted body"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        let scope = scope(fact.id(), ReplicaBodySelection::Full);
        let other = FileFetchId::from_bytes([0x94; 32]);
        let handle = local(&receiver, &pair.actors[1]);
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
        let attempts = FileFetchAttempts::new(&handle);
        let mut sources = DeviceSourceQueue::new();
        sources
            .insert(receiver.kernel().unwrap(), connection.clone())
            .unwrap();
        let mut schedule = FileFetchSchedule::new(&handle, sources);
        let key = index();
        let mut scan = schedule.scan();
        let first_turn = scan.next(&mut receiver).unwrap().unwrap();
        assert_eq!(first_turn.id, FETCH);
        let first = attempts
            .begin(first_turn, &receiver, &key, RESPONSE_BUDGET)
            .unwrap()
            .unwrap();
        assert!(scan.next(&mut receiver).unwrap().is_none());
        drop(scan);
        let (first, incoming) = tokio::join!(first.exchange(), a.accept_resource());
        let mut first = first.unwrap();
        let ResourceIncoming::Metadata(incoming) = incoming.unwrap() else {
            panic!("expected the original metadata phase");
        };
        let server = incoming.qualify(&sender, &[]).unwrap();
        for expected in [
            FileFetchProgress::Progressed,
            FileFetchProgress::NeedsNetwork,
        ] {
            assert_eq!(
                first
                    .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                    .unwrap(),
                expected
            );
        }
        let mut waits = FileFetchWaits::new();
        // The native queue can move between executor threads without spawning
        // tasks or borrowing the resource session across network waits.
        fn is_send(_: &impl Send) {}
        is_send(&waits);
        waits.exchange(first);
        let unanswered = tokio::select! {
            request = server.receive() => request.unwrap().unwrap(),
            _ = waits.next() => panic!("the first source has not replied"),
        };
        assert_eq!(waits.len(), 1);
        // Dropping this observation must preserve the original in-flight IO.
        assert!(
            pin!(waits.next())
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(waits.len(), 1);
        // Subscribe before inspecting work. Every pair is already admitted,
        // so a finite scan ends and the host can wait without spinning.
        let mut changed = receiver.file_fetch_changed(&handle).unwrap();
        let mut scan = schedule.scan();
        let duplicate = scan.next(&mut receiver).unwrap().unwrap();
        assert!(
            attempts
                .begin(duplicate, &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .is_none()
        );
        assert!(scan.next(&mut receiver).unwrap().is_none());
        drop(scan);
        // Arrival before the first poll must remain visible. Losing the
        // select's network observation must preserve its unanswered owner.
        request(&mut receiver, &handle, other, &scope);
        let local_ids = [
            FileFetchId::from_bytes([0x96; 32]),
            FileFetchId::from_bytes([0x97; 32]),
        ];
        for id in local_ids {
            request(&mut receiver, &handle, id, &scope);
            waits.resume(
                attempts
                    .begin(turn(id, &connection), &receiver, &key, RESPONSE_BUDGET)
                    .unwrap()
                    .unwrap(),
            );
        }
        let completed = receiver.file_fetch_changed(&handle).unwrap();
        let successor = FileFetchId::from_bytes([0x99; 32]);
        let ((), statuses) = tokio::join!(
            async {
                for _ in 0..2 {
                    let ResourceIncoming::Metadata(incoming) = a.accept_resource().await.unwrap()
                    else {
                        panic!("expected metadata from the next pending wish");
                    };
                    serve_metadata(incoming.qualify(&sender, &[]).unwrap(), &sender).await;
                    let incoming = accept_body(&a).await.unwrap();
                    assert_eq!(incoming.scope(), &scope);
                    let server = incoming
                        .qualify(&mut sender, &mut objects, &key, &[])
                        .unwrap();
                    serve(server, &sender, &objects).await;
                }
            },
            async {
                let mut local_turns = 0;
                let mut statuses = Vec::new();
                let mut cleaned = 0;
                loop {
                    // Yield between bounded service steps so independent host
                    // events and network futures also get executor time.
                    tokio::task::yield_now().await;
                    let ready = match waits.next_or_changed(&mut changed).await {
                        FileFetchEvent::Changed => {
                            // Rearm before cleanup or selection. Completion and
                            // UI requests may coalesce into this one wake.
                            changed = receiver.file_fetch_changed(&handle).unwrap();
                            cleaned += waits.cancel_finished(&receiver, &handle).unwrap();
                            let mut scan = schedule.scan();
                            while let Some(turn) = scan.next(&mut receiver).unwrap() {
                                if let Some(attempt) = attempts
                                    .begin(turn, &receiver, &key, RESPONSE_BUDGET)
                                    .unwrap()
                                {
                                    waits.resume(attempt);
                                }
                            }
                            continue;
                        }
                        FileFetchEvent::Ready(ready) => ready,
                    };
                    if local_ids.contains(&ready.id) {
                        assert_eq!(ready.id, local_ids[local_turns % local_ids.len()]);
                        local_turns += 1;
                        // Keep independent local work ready throughout both
                        // acquisitions without opening additional streams.
                        waits.resume(ready.into_result().unwrap());
                        continue;
                    }
                    assert_eq!(
                        ready.id,
                        if statuses.is_empty() {
                            other
                        } else {
                            successor
                        }
                    );
                    assert!(std::ptr::eq(ready.connection(), &*connection));
                    let report = waits.dispatch(
                        ready,
                        &mut receiver,
                        &mut received,
                        &[],
                        &mut Entropy(0x78),
                    );
                    match report.into_outcome() {
                        FileFetchOutcome::Progressed(_) => {}
                        FileFetchOutcome::Acquired(status) => {
                            statuses.push(status);
                            if statuses.len() == 2 {
                                assert!(local_turns >= local_ids.len());
                                assert_eq!(cleaned, 1);
                                return statuses;
                            }
                            assert_eq!(waits.len(), 3);
                            // Simulate a UI turn after completion: remove the
                            // unanswered wish and add work before observing the
                            // already signalled completion notification.
                            receiver
                                .cancel_file_fetch(&handle, FETCH, &mut Entropy(0x79))
                                .unwrap();
                            request(&mut receiver, &handle, successor, &scope);
                        }
                        _ => panic!("unexpected host dispatch outcome"),
                    }
                }
            }
        );
        assert_eq!(
            statuses
                .iter()
                .map(|status| (status.id, status.phase))
                .collect::<Vec<_>>(),
            [
                (other, FileFetchPhase::Acquired),
                (successor, FileFetchPhase::Acquired)
            ],
        );
        assert!(
            pin!(completed)
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        );
        for object in &body.ordered {
            assert_eq!(
                received.bytes.get(&object.id()),
                objects.bytes.get(&object.id())
            );
        }
        assert_eq!(waits.len(), 2);
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Cancelled
        );
        // Runtime cancellation reclaims the original slot before any next
        // poll and leaves the durable wish unchanged and immediately retryable.
        assert_eq!(waits.cancel(local_ids[0]), 1);
        assert_eq!(waits.cancel(FETCH), 0);
        assert_eq!(waits.cancel_connection(&connection), 1);
        assert!(waits.is_empty());
        assert!(waits.next().await.is_none());
        assert!(matches!(
            attempts.begin(turn(FETCH, &connection), &receiver, &key, RESPONSE_BUDGET),
            Err(TransportError::Service(IntentError::InvalidFileFetch))
        ));
        for id in local_ids {
            let retry = attempts
                .begin(turn(id, &connection), &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .unwrap();
            drop(retry);
            assert_eq!(
                receiver.file_fetch_status(&handle, id).unwrap().phase,
                FileFetchPhase::Pending
            );
        }
        drop(unanswered);
        drop((waits, attempts, schedule, connection, a));
        wa.await.unwrap();
        wb.await.unwrap();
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
async fn multiplexed_shared_wait_reclaims_a_cancelled_leaders_transfer_and_completes() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"one original transfer after leader cancellation"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let scope = scope(fact.id(), ReplicaBodySelection::Full);
        let other = FileFetchId::from_bytes([0x95; 32]);
        let handle = local(&receiver, &pair.actors[1]);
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
        let key = index();
        let mut opened = Vec::new();
        for id in [FETCH, other] {
            let attempt = b
                .begin_file_fetch(&receiver, &handle, id, &key, RESPONSE_BUDGET)
                .unwrap();
            let (attempt, incoming) = tokio::join!(attempt.exchange(), a.accept_resource());
            let mut attempt = attempt.unwrap();
            let ResourceIncoming::Metadata(incoming) = incoming.unwrap() else {
                panic!("expected metadata");
            };
            let metadata = incoming.qualify(&sender, &[]).unwrap();
            // Already retained metadata takes the original local handoff,
            // without a request or a second completion record.
            for _ in 0..2 {
                assert_eq!(
                    attempt
                        .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                        .unwrap(),
                    FileFetchProgress::Progressed
                );
            }
            assert!(metadata.receive().await.unwrap().is_none());
            let (attempt, incoming) = tokio::join!(attempt.exchange(), accept_body(&a));
            let mut attempt = attempt.unwrap();
            let server = incoming
                .unwrap()
                .qualify(&mut sender, &mut objects, &key, &[])
                .unwrap();
            assert_eq!(
                attempt
                    .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                    .unwrap(),
                FileFetchProgress::Progressed
            );
            opened.push((server, attempt));
        }
        let (server_b, mut waiter) = opened.pop().unwrap();
        let (server_a, mut leader) = opened.pop().unwrap();
        drop(opened);
        for (attempt, expected) in [
            (&mut leader, FileFetchProgress::NeedsNetwork),
            (&mut waiter, FileFetchProgress::WaitingForShared),
        ] {
            assert_eq!(
                attempt
                    .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                    .unwrap(),
                expected
            );
        }
        let mut waits = FileFetchWaits::new();
        waits.wait_for_shared(waiter);
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(
            pin!(waits.next())
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        receiver
            .cancel_file_fetch(&handle, FETCH, &mut Entropy(0x77))
            .unwrap();
        let before = wakes.count();
        drop(leader);
        assert!(wakes.count() > before);
        assert!(server_a.receive().await.is_err());
        let ready = waits.next().await.unwrap();
        assert_eq!(ready.id, other);
        let mut waiter = ready.into_result().unwrap();
        let ((), status) = tokio::join!(serve(server_b, &sender, &objects), async {
            loop {
                match waiter
                    .advance(&mut receiver, &mut received, &[], &mut Entropy(0x78))
                    .unwrap()
                {
                    FileFetchProgress::NeedsNetwork => waits.exchange(waiter),
                    FileFetchProgress::Complete => {
                        return waiter
                            .finish(&mut receiver, &received, &mut Entropy(0x7a))
                            .unwrap();
                    }
                    FileFetchProgress::Body(_) => continue,
                    progress => panic!("unexpected shared takeover: {progress:?}"),
                }
                let ready = waits.next().await.unwrap();
                assert_eq!(ready.id, other);
                waiter = ready.into_result().unwrap();
            }
        });
        assert_eq!((status.id, status.phase), (other, FileFetchPhase::Acquired));
        assert!(waits.is_empty());
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Cancelled
        );
        drop(waits);
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
