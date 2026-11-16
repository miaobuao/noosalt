use std::sync::Arc;

use resource_core::repository::RepositoryError;
use resource_iroh::{
    DeviceSourceQueue, FileFetchAttempts, FileFetchOutcome, FileFetchSchedule, FileFetchTurn,
    TransportEndpoint,
};
use resource_types::replication::ReplicaBodyRequest;

use super::*;

#[tokio::test]
async fn another_source_finishes_a_wish_while_its_negative_source_is_delayed() {
    deadline(async {
        for timer_ready in [false, true] {
            let endpoints = [
                TransportEndpoint::bind(builder()).await.unwrap(),
                TransportEndpoint::bind(builder()).await.unwrap(),
                TransportEndpoint::bind(builder()).await.unwrap(),
            ];
            let actors = [
                Actor::new(10, endpoints[0].id()),
                Actor::new(30, endpoints[1].id()),
                Actor::new(50, endpoints[2].id()),
            ];
            let (missing, _) = setup(TestRepository::default(), &actors, 0, true);
            let (mut receiver, _) = setup(TestRepository::default(), &actors, 1, true);
            let (mut available, _) = setup(TestRepository::default(), &actors, 2, true);
            let mut objects = Objects::default();
            let mut received = Objects::default();
            let body = Body::new(&[b"the original body from another admitted device"]);
            body.cache(&mut available, &mut objects);
            let fact = body.retain(&mut available, &actors[0], vec![]);
            let handle = local(&receiver, &actors[1]);
            let selection = scope(fact.id(), ReplicaBodySelection::Full);
            request(&mut receiver, &handle, FETCH, &selection);
            let mut watchers = Vec::new();
            let mut peers = Vec::new();
            let mut sources = DeviceSourceQueue::new();
            for (position, sender) in [(0, &missing), (2, &available)] {
                let (outgoing, incoming) = tokio::join!(
                    endpoints[position].connect(endpoints[1].addr()),
                    endpoints[1].accept(),
                );
                let (outgoing, outgoing_watch) = outgoing.unwrap();
                let (incoming, incoming_watch) = incoming.unwrap().unwrap();
                watchers.extend([tokio::spawn(outgoing_watch), tokio::spawn(incoming_watch)]);
                let [peer, connection] = authenticate_peers(
                    [outgoing, incoming],
                    [&actors[position], &actors[1]],
                    [sender.kernel().unwrap(), receiver.kernel().unwrap()],
                )
                .await;
                let connection = Arc::new(connection);
                sources
                    .insert(receiver.kernel().unwrap(), connection.clone())
                    .unwrap();
                peers.push((peer, connection));
            }
            let [
                (missing_peer, missing_connection),
                (available_peer, available_connection),
            ] = peers.try_into().ok().unwrap();
            let mut schedule = FileFetchSchedule::new(&handle, sources);
            let attempts = FileFetchAttempts::new(&handle);
            let key = index();
            let mut scan = schedule.scan();
            let turn = scan.next(&mut receiver).unwrap().unwrap();
            assert!(Arc::ptr_eq(&turn.connection, &missing_connection));
            let attempt = attempts
                .begin(turn, &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .unwrap();
            let (attempt, incoming) =
                tokio::join!(attempt.exchange(), missing_peer.accept_resource());
            let mut attempt = attempt.unwrap();
            let ResourceIncoming::Metadata(incoming) = incoming.unwrap() else {
                panic!("expected exact metadata from the first source");
            };
            let server = incoming.qualify(&missing, &[]).unwrap();
            for expected in [
                FileFetchProgress::Progressed,
                FileFetchProgress::NeedsNetwork,
            ] {
                assert_eq!(
                    attempt
                        .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                        .unwrap(),
                    expected
                );
            }
            let (attempt, server) = tokio::join!(attempt.exchange(), async {
                let mut reply = server
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .prepare_reply(&missing)
                    .unwrap();
                poll_fn(|cx| reply.poll_send(&missing, cx)).await.unwrap()
            });
            let independent_handle = local(&receiver, &actors[1]);
            let independent_attempts = FileFetchAttempts::new(&independent_handle);
            let mut waits = FileFetchWaits::new();
            waits.resume(attempt.unwrap());
            let ready = waits.next().await.unwrap();
            let report = waits.dispatch(ready, &mut receiver, &mut received, &[], &mut NoEntropy);
            assert_eq!(report.id, FETCH);
            assert!(std::ptr::eq(report.connection(), &*missing_connection));
            let FileFetchOutcome::Unavailable {
                fact: unavailable,
                attempt,
            } = report.into_outcome()
            else {
                panic!("expected the first source's explicit unavailable decision");
            };
            assert_eq!(unavailable, fact.id());
            assert!(waits.is_empty());
            let (timer, wake) = tokio::sync::oneshot::channel::<()>();
            let mut timer = Some(timer);
            waits.resume_after(*attempt, async move {
                wake.await.unwrap();
            });
            assert!(
                pin!(waits.next())
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            let mut missing_request = Box::pin(server.receive());
            assert!(
                missing_request
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            // Subscribe before resuming selection. The first source keeps its
            // slot, but cannot prevent the same wish visiting another source.
            let changed = receiver.file_fetch_changed(&handle).unwrap();
            let turn = scan.next(&mut receiver).unwrap().unwrap();
            assert_eq!(turn.id, FETCH);
            assert!(Arc::ptr_eq(&turn.connection, &available_connection));
            waits.resume(
                attempts
                    .begin(turn, &receiver, &key, RESPONSE_BUDGET)
                    .unwrap()
                    .unwrap(),
            );
            assert!(scan.next(&mut receiver).unwrap().is_none());
            drop(scan);
            let other = FileFetchId::from_bytes([0x98; 32]);
            request(&mut receiver, &handle, other, &selection);
            let (other_timer, other_wake) = tokio::sync::oneshot::channel::<()>();
            waits.resume_after(
                attempts
                    .begin(
                        FileFetchTurn {
                            id: other,
                            connection: available_connection.clone(),
                        },
                        &receiver,
                        &key,
                        RESPONSE_BUDGET,
                    )
                    .unwrap()
                    .unwrap(),
                async move {
                    other_wake.await.unwrap();
                },
            );
            // This container may also carry independently coordinated work.
            // An equal private ID under another handle is not ours to cancel.
            let (independent_timer, independent_wake) = tokio::sync::oneshot::channel::<()>();
            waits.resume_after(
                independent_attempts
                    .begin(
                        FileFetchTurn {
                            id: FETCH,
                            connection: missing_connection.clone(),
                        },
                        &receiver,
                        &key,
                        RESPONSE_BUDGET,
                    )
                    .unwrap()
                    .unwrap(),
                async move {
                    independent_wake.await.unwrap();
                },
            );
            let ((), status) = tokio::join!(
                async {
                    let ResourceIncoming::Metadata(incoming) =
                        available_peer.accept_resource().await.unwrap()
                    else {
                        panic!("expected exact metadata from the alternate source");
                    };
                    serve_metadata(incoming.qualify(&available, &[]).unwrap(), &available).await;
                    let incoming = accept_body(&available_peer).await.unwrap();
                    assert_eq!(incoming.scope(), &selection);
                    let server = incoming
                        .qualify(&mut available, &mut objects, &key, &[])
                        .unwrap();
                    serve(server, &available, &objects).await;
                },
                async {
                    let mut publication_failed = false;
                    let mut retry_object = None;
                    loop {
                        tokio::task::yield_now().await;
                        let ready = waits.next().await.unwrap();
                        assert_eq!(ready.id, FETCH);
                        assert!(std::ptr::eq(ready.connection(), &*available_connection));
                        // Expire the old source immediately before the final
                        // local completion dispatch, without dispatching it.
                        if timer_ready
                            && received.bytes.len() == body.ordered.len()
                            && let Some(timer) = timer.take()
                        {
                            timer.send(()).unwrap();
                        }
                        let report = waits.dispatch(
                            ready,
                            &mut receiver,
                            &mut received,
                            &[],
                            &mut Entropy(0x78),
                        );
                        let progress = match report.into_outcome() {
                            FileFetchOutcome::Progressed(progress) => progress,
                            FileFetchOutcome::Failed {
                                error:
                                    TransportError::Service(IntentError::Repository(
                                        RepositoryError::Unavailable,
                                    )),
                                attempt: Some(attempt),
                            } => {
                                assert!(!publication_failed);
                                assert!(retry_object.is_some());
                                publication_failed = true;
                                // Dispatch preserves the exact staged bytes
                                // and does not choose a retry or timer.
                                assert_eq!(waits.len(), 3);
                                waits.resume_after(*attempt, async {});
                                continue;
                            }
                            FileFetchOutcome::Failed { error, .. } => {
                                panic!("unexpected alternate failure: {error:?}");
                            }
                            FileFetchOutcome::Acquired(status) => {
                                assert!(publication_failed);
                                break status;
                            }
                            FileFetchOutcome::Unavailable { .. } => {
                                panic!("the alternate source has all originals");
                            }
                        };
                        if publication_failed && let Some(id) = retry_object.take() {
                            // A delayed local retry keeps the staged ciphertext
                            // and original transfer; it needs no new exchange.
                            assert_eq!(
                                progress,
                                FileFetchProgress::Body(BodyFetchProgress::Retained(id))
                            );
                        }
                        match progress {
                            FileFetchProgress::Body(BodyFetchProgress::Staged(id))
                                if !publication_failed =>
                            {
                                retry_object = Some(id);
                                received.publication_error = Some(RepositoryError::Unavailable);
                            }
                            FileFetchProgress::NeedsNetwork
                            | FileFetchProgress::WaitingForShared
                            | FileFetchProgress::Progressed
                            | FileFetchProgress::Metadata(MetadataFetchProgress::Retained(_))
                            | FileFetchProgress::Body(_) => {}
                            progress => panic!("unexpected alternate progress: {progress:?}"),
                        }
                    }
                }
            );
            assert_eq!((status.id, status.phase), (FETCH, FileFetchPhase::Acquired));
            assert!(
                pin!(changed)
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
            // Successful original finish discarded the old source before
            // returning the event, even when its delay had already expired.
            if let Some(timer) = timer {
                assert!(timer.is_closed());
            } else {
                assert!(timer_ready);
            }
            assert_eq!(waits.len(), 2);
            assert!(!independent_timer.is_closed());
            // The primary handle has only its other pending wish left.
            assert_eq!(waits.cancel_finished(&receiver, &handle).unwrap(), 0);
            assert!(!independent_timer.is_closed());
            assert_eq!(
                waits
                    .cancel_finished(&receiver, &independent_handle)
                    .unwrap(),
                1
            );
            assert!(independent_timer.is_closed());
            drop(independent_attempts);
            assert!(!other_timer.is_closed());
            assert_eq!(
                receiver.file_fetch_status(&handle, other).unwrap().phase,
                FileFetchPhase::Pending
            );
            let other_turn = || FileFetchTurn {
                id: other,
                connection: available_connection.clone(),
            };
            assert!(
                attempts
                    .begin(other_turn(), &receiver, &key, RESPONSE_BUDGET)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(waits.cancel(other), 1);
            assert!(other_timer.is_closed());
            drop(
                attempts
                    .begin(other_turn(), &receiver, &key, RESPONSE_BUDGET)
                    .unwrap()
                    .unwrap(),
            );
            assert!(waits.is_empty());
            assert!(waits.next().await.is_none());
            assert!(missing_request.await.is_err());
            let stale = resource_iroh::FileFetchTurn {
                id: FETCH,
                connection: missing_connection.clone(),
            };
            assert!(matches!(
                attempts.begin(stale, &receiver, &key, RESPONSE_BUDGET),
                Err(TransportError::Service(IntentError::InvalidFileFetch))
            ));
            assert_eq!(receiver.pending_file_fetch_count(&handle).unwrap(), 1);
            assert_eq!(receiver.file_fetches(&handle).unwrap().count(), 2);
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
            assert_eq!(missing.kernel().unwrap().retained_fact_count(), 0);
            assert_eq!(received.bytes.len(), body.ordered.len());
            for object in &body.ordered {
                assert_eq!(received.bytes.get(&object.id()), Some(object));
            }
            assert_eq!(
                receiver
                    .plan_collection(&body.ids())
                    .unwrap()
                    .objects()
                    .len(),
                body.ordered.len()
            );
            drop((waits, attempts, schedule));
            drop((
                missing_peer,
                missing_connection,
                available_peer,
                available_connection,
            ));
            for watcher in watchers {
                watcher.await.unwrap();
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_terminated_body_driver_cannot_keep_its_lease_and_admission_during_a_delay() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let mut received = Objects::default();
        let body = Body::new(&[b"the peer ends before this block arrives"]);
        let fact = body.retain(&mut receiver, &pair.actors[0], vec![]);
        let root = &body.ordered[0];
        receiver
            .cache_object(&mut received, root, &mut Entropy(0x76))
            .unwrap();
        let roots = CanonicalSet::new(vec![root.id()]);
        let handle = local(&receiver, &pair.actors[0]);
        let selection = scope(fact.id(), ReplicaBodySelection::Full);
        request(&mut receiver, &handle, FETCH, &selection);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = Arc::new(
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await,
        );
        let attempts = FileFetchAttempts::new(&handle);
        let key = index();
        let turn = || FileFetchTurn {
            id: FETCH,
            connection: link.clone(),
        };
        let attempt = attempts
            .begin(turn(), &receiver, &key, RESPONSE_BUDGET)
            .unwrap()
            .unwrap();
        let (attempt, (metadata_send, mut metadata_recv)) =
            tokio::join!(attempt.exchange(), async {
                let (send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, RESPONSE_BUDGET).await,
                    ReplicaMetadataScope::Facts { target: target() }.to_canonical_bytes()
                );
                (send, recv)
            });
        let mut attempt = attempt.unwrap();
        for _ in 0..2 {
            assert_eq!(
                attempt
                    .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                    .unwrap(),
                FileFetchProgress::Progressed
            );
        }
        assert!(metadata_recv.read_to_end(0).await.unwrap().is_empty());
        drop((metadata_send, metadata_recv));
        let (attempt, (mut send, mut recv)) = tokio::join!(attempt.exchange(), async {
            let (send, mut recv) = raw.accept_bi().await.unwrap();
            assert_eq!(
                raw_read(&mut recv, RESPONSE_BUDGET).await,
                selection.to_canonical_bytes()
            );
            (send, recv)
        });
        let mut attempt = attempt.unwrap();
        for expected in [
            FileFetchProgress::Progressed,
            FileFetchProgress::Body(BodyFetchProgress::Retained(root.id())),
            FileFetchProgress::NeedsNetwork,
        ] {
            assert_eq!(
                attempt
                    .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                    .unwrap(),
                expected
            );
        }
        let (attempt, ()) = tokio::join!(attempt.exchange(), async {
            assert_eq!(
                raw_read(&mut recv, RESPONSE_BUDGET).await,
                ReplicaBodyRequest::At { ordinal: 1 }.to_canonical_bytes()
            );
            raw_write(
                &mut send,
                &ReplicaBodyResponse::Complete.to_canonical_bytes(),
            )
            .await;
        });
        let mut attempt = attempt.unwrap();
        assert!(matches!(
            attempt.advance(&mut receiver, &mut received, &[], &mut NoEntropy),
            Err(TransportError::UnexpectedEnd)
        ));
        assert!(matches!(
            receiver.plan_collection(&roots),
            Err(IntentError::Retention(
                resource_core::retention::RetentionError::IncompleteClosure(id)
            )) if id == body.ordered[1].id()
        ));
        let before = (
            received.recoveries,
            received.reads.get(),
            received.bytes.len(),
        );
        let mut waits = FileFetchWaits::new();
        let (timer, wake) = tokio::sync::oneshot::channel::<()>();
        waits.resume_after(attempt, async move {
            wake.await.unwrap();
        });
        // No timer wake or lifecycle change is needed: this driver's stream
        // has already failed, so a delay cannot preserve usable buffered work.
        let ready = waits.next().await.unwrap();
        assert_eq!(ready.id, FETCH);
        assert!(std::ptr::eq(ready.connection(), &*link));
        let report = waits.dispatch(ready, &mut receiver, &mut received, &[], &mut NoEntropy);
        assert_eq!(report.id, FETCH);
        assert!(std::ptr::eq(report.connection(), &*link));
        assert!(matches!(
            report.into_outcome(),
            FileFetchOutcome::Failed {
                error: TransportError::Finished,
                attempt: None,
            }
        ));
        assert!(timer.is_closed());
        assert!(waits.is_empty());
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len(),
            ),
            before
        );
        assert!(
            receiver
                .plan_collection(&roots)
                .unwrap()
                .objects()
                .eq([root.id()])
        );
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Pending
        );
        // The original pair is immediately available to a fresh attempt.
        drop(
            attempts
                .begin(turn(), &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .unwrap(),
        );
        drop((waits, attempts, link, send, recv));
        watcher.await.unwrap();
    })
    .await;
}
