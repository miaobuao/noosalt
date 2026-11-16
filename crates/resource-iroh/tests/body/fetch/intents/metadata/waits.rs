use std::sync::Arc;

use resource_iroh::{
    DeviceSourceQueue, FileFetchAction, FileFetchAttempts, FileFetchDriver, FileFetchOutcome,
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
        let local_ids = [
            FileFetchId::from_bytes([0x96; 32]),
            FileFetchId::from_bytes([0x97; 32]),
        ];
        let handle = local(&receiver, &pair.actors[1]);
        request(&mut receiver, &handle, FETCH, &scope);
        request(&mut receiver, &handle, local_ids[0], &scope);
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
        let key = index();
        let mut driver = FileFetchDriver::new(
            &receiver,
            &handle,
            &key,
            DeviceSourceQueue::new(),
            RESPONSE_BUDGET,
        )
        .unwrap();
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Scan));
        assert!(
            driver
                .advance(action, &mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap()
                .is_none()
        );
        assert!(
            pin!(driver.next())
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(
            driver.insert_source(receiver.kernel().unwrap(), connection.clone()).unwrap()
        );
        assert!(
            !driver.insert_source(receiver.kernel().unwrap(), connection.clone()).unwrap()
        );
        // Stop mid-sweep, then add a wish. Changed must beat both the old
        // scan and its ready owner, and the fresh pass must include the arrival.
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Scan));
        assert!(
            driver
                .advance(action, &mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap()
                .is_none()
        );
        assert_eq!(driver.waits_mut().len(), 1);
        request(&mut receiver, &handle, other, &scope);
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Changed));
        assert!(
            driver
                .advance(action, &mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap()
                .is_none()
        );
        let mut paused = Vec::new();
        let mut scans = 0;
        loop {
            let action = {
                let mut next = pin!(driver.next());
                match next.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                    Poll::Ready(action) => action,
                    Poll::Pending => break,
                }
            };
            match action {
                FileFetchAction::Scan => {
                    scans += 1;
                    assert!(
                        driver
                            .advance(action, &mut receiver, &mut received, &[], &mut NoEntropy)
                            .unwrap()
                            .is_none()
                    );
                }
                FileFetchAction::Ready(ready) => paused.push(ready.into_result().unwrap()),
                FileFetchAction::Changed => panic!("no change during the finite pass"),
            }
        }
        // Three individual selections (including the occupied FETCH), then
        // one exhaustion observation. A single scan cannot drain the pass.
        assert_eq!(scans, 4);
        assert_eq!(paused.len(), 3);
        let first = paused.iter().position(|attempt| attempt.id() == FETCH).unwrap();
        driver.waits_mut().resume(paused.swap_remove(first));
        // The coordinator owns no session borrow across network observations.
        fn is_send(_: &impl Send) {}
        is_send(&driver);
        let server = async {
            let ReplicaIncoming::Metadata(incoming) = a.accept_replica().await.unwrap() else {
                panic!("expected the original metadata phase");
            };
            incoming.qualify(&sender, &[]).unwrap().receive().await.unwrap().unwrap()
        };
        let unanswered = {
            let mut server = pin!(server);
            loop {
                tokio::select! {
                    request = &mut server => break request,
                    action = driver.next() => {
                        if let Some(report) = driver.advance(
                            action, &mut receiver, &mut received, &[], &mut NoEntropy,
                        ).unwrap() {
                            assert_eq!(report.id, FETCH);
                            assert!(matches!(report.into_outcome(), FileFetchOutcome::Progressed(_)));
                        }
                    }
                }
            }
        };
        // Cancelling a borrowed observation preserves the unanswered owner.
        assert!(
            pin!(driver.next())
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(driver.waits_mut().len(), 1);
        for attempt in paused {
            driver.waits_mut().resume(attempt);
        }
        // Arrival before the next poll survives the cancelled network
        // observation, while existing pairs retain their admission slots.
        request(&mut receiver, &handle, local_ids[1], &scope);
        let completed = receiver.file_fetch_changed(&handle).unwrap();
        let successor = FileFetchId::from_bytes([0x99; 32]);
        let ((), statuses) = tokio::join!(
            async {
                for _ in 0..2 {
                    let ReplicaIncoming::Metadata(incoming) = a.accept_replica().await.unwrap()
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
                let mut local_turns = [0; 2];
                let mut statuses = Vec::new();
                let mut previous_scan = false;
                loop {
                    tokio::task::yield_now().await;
                    let action = driver.next().await;
                    let is_scan = matches!(action, FileFetchAction::Scan);
                    if let FileFetchAction::Ready(ready) = action {
                        if let Some(position) = local_ids.iter().position(|id| *id == ready.id) {
                            local_turns[position] += 1;
                            // Preserve the original admission while keeping local
                            // work ready throughout both real acquisitions.
                            driver.waits_mut().resume(ready.into_result().unwrap());
                            previous_scan = false;
                            continue;
                        }
                        assert_eq!(
                            ready.id,
                            if statuses.is_empty() { other } else { successor },
                        );
                        assert!(std::ptr::eq(ready.connection(), &*connection));
                        let report = driver.advance(
                            FileFetchAction::Ready(ready),
                            &mut receiver,
                            &mut received,
                            &[],
                            &mut Entropy(0x78),
                        ).unwrap().unwrap();
                        match report.into_outcome() {
                            FileFetchOutcome::Progressed(_) => {}
                            FileFetchOutcome::Acquired(status) => {
                                statuses.push(status);
                                if statuses.len() == 2 {
                                    assert!(local_turns.iter().all(|count| *count > 0));
                                    assert_eq!(driver.waits_mut().cancel(FETCH), 0);
                                    return statuses;
                                }
                                assert_eq!(driver.waits_mut().len(), 3);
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
                        previous_scan = false;
                    } else {
                        // With continuously ready local work, finite scans
                        // must yield between individual candidate selections.
                        assert!(!is_scan || !previous_scan || local_turns == [0; 2]);
                        assert!(driver.advance(
                            action,
                            &mut receiver,
                            &mut received,
                            &[],
                            &mut NoEntropy,
                        ).unwrap().is_none());
                        previous_scan = is_scan;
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
        assert_eq!(driver.waits_mut().len(), 2);
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Cancelled
        );
        assert!(driver.remove_source(&connection));
        assert!(driver.waits_mut().is_empty());
        assert!(!driver.remove_source(&connection));
        // The removal leaves a finite empty scan, then an actual pending wait.
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Changed));
        assert!(
            driver
                .advance(action, &mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap()
                .is_none()
        );
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Scan));
        assert!(
            driver
                .advance(action, &mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap()
                .is_none()
        );
        assert!(
            pin!(driver.next())
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let attempts = FileFetchAttempts::new(&handle);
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
        drop((driver, attempts, connection, a));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn continuous_changes_yield_to_ready_work_and_scans_without_bypassing_cancellation() {
    deadline(async {
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(
            FactId::from_object_id(ObjectId::from_bytes([0xb1; 32])),
            ReplicaBodySelection::Full,
        );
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
        let source = Arc::new(b);
        let key = index();
        let mut objects = Objects::default();
        let mut driver = FileFetchDriver::new(
            &receiver,
            &handle,
            &key,
            DeviceSourceQueue::new(),
            RESPONSE_BUDGET,
        )
        .unwrap();
        driver
            .insert_source(receiver.kernel().unwrap(), source.clone())
            .unwrap();
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Scan));
        assert!(
            driver
                .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                .unwrap()
                .is_none()
        );
        assert_eq!(driver.waits_mut().len(), 1);

        // Every host turn brings a real journaled arrival and cancellation.
        // The stable wish stays ready; observing it does not open a stream.
        for turn in 0..17u8 {
            let mut bytes = [0xa3; 32];
            bytes[0] = turn;
            let transient = FileFetchId::from_bytes(bytes);
            request(&mut receiver, &handle, transient, &scope);
            receiver
                .cancel_file_fetch(&handle, transient, &mut Entropy(0x7b))
                .unwrap();
            let action = driver.next().await;
            match turn % 4 {
                0 | 2 => {
                    assert!(matches!(action, FileFetchAction::Changed));
                    assert!(
                        driver
                            .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                            .unwrap()
                            .is_none()
                    );
                }
                1 => {
                    let FileFetchAction::Ready(ready) = action else {
                        panic!("continuous changes starved ready work");
                    };
                    assert_eq!(ready.id, FETCH);
                    driver.waits_mut().resume(ready.into_result().unwrap());
                }
                3 => {
                    assert!(matches!(action, FileFetchAction::Scan));
                    assert!(
                        driver
                            .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                            .unwrap()
                            .is_none()
                    );
                }
                _ => unreachable!(),
            }
            assert_eq!(driver.waits_mut().len(), 1);
            assert_eq!(receiver.pending_file_fetch_count(&handle).unwrap(), 1);
        }
        // A fresh cancellation is deliberately deferred behind one ready
        // turn. Dispatch must still reject it before entropy or object IO.
        receiver
            .cancel_file_fetch(&handle, FETCH, &mut Entropy(0x7c))
            .unwrap();
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Ready(_)));
        let report = driver
            .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy)
            .unwrap()
            .unwrap();
        assert_eq!(report.id, FETCH);
        assert!(matches!(
            report.into_outcome(),
            FileFetchOutcome::Failed {
                error: TransportError::Service(IntentError::InvalidFileFetch),
                attempt: Some(_),
            }
        ));
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Changed));
        assert!(
            driver
                .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                .unwrap()
                .is_none()
        );
        assert!(driver.waits_mut().is_empty());
        assert_eq!(objects.reads.get(), 0);
        assert_eq!(objects.recoveries, 0);
        assert!(objects.bytes.is_empty());
        drop((driver, source, a));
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
            let (attempt, incoming) = tokio::join!(attempt.exchange(), a.accept_replica());
            let mut attempt = attempt.unwrap();
            let ReplicaIncoming::Metadata(incoming) = incoming.unwrap() else {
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
