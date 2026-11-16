use std::sync::Arc;

use resource_iroh::{DeviceSourceQueue, FileFetchAttempts, FileFetchSchedule, TransportEndpoint};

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
            let mut attempt = attempt.unwrap();
            assert_eq!(
                attempt
                    .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                    .unwrap(),
                FileFetchProgress::Metadata(MetadataFetchProgress::Unavailable(fact.id()))
            );
            let mut waits = FileFetchWaits::new();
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
                    loop {
                        tokio::task::yield_now().await;
                        let ready = waits.next().await.unwrap();
                        assert_eq!(ready.id, FETCH);
                        assert!(std::ptr::eq(ready.connection(), &*available_connection));
                        let mut attempt = ready.into_result().unwrap();
                        match attempt
                            .advance(&mut receiver, &mut received, &[], &mut Entropy(0x78))
                            .unwrap()
                        {
                            FileFetchProgress::NeedsNetwork => waits.exchange(attempt),
                            FileFetchProgress::WaitingForShared => waits.wait_for_shared(attempt),
                            FileFetchProgress::Progressed
                            | FileFetchProgress::Metadata(MetadataFetchProgress::Retained(_))
                            | FileFetchProgress::Body(_) => waits.resume(attempt),
                            FileFetchProgress::Complete => {
                                break attempt
                                    .finish(&mut receiver, &received, &mut Entropy(0x7a))
                                    .unwrap();
                            }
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
            assert_eq!(waits.len(), 1);
            // Even an expired delay must be discarded when the completion
            // event removes the need for this source. Do not retry it first.
            if timer_ready {
                timer.send(()).unwrap();
            } else {
                assert!(!timer.is_closed());
                assert_eq!(waits.cancel(FETCH), 1);
                assert!(timer.is_closed());
            }
            if timer_ready {
                assert_eq!(waits.cancel(FETCH), 1);
            }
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
            assert_eq!(receiver.pending_file_fetch_count(&handle).unwrap(), 0);
            assert_eq!(receiver.file_fetches(&handle).unwrap().count(), 1);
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
