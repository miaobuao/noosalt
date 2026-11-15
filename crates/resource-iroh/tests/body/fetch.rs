use resource_core::repository::RepositoryError;
use resource_iroh::{BodyFetch, BodyFetchProgress};

use super::*;

#[path = "fetch/intents.rs"]
mod intents;

async fn serve<'c, 'k>(mut server: BodyServer<'c, 'k>, sender: &Session, objects: &Objects) {
    while let Some(request) = server.receive().await.unwrap() {
        let mut reply = request.prepare_reply(sender, objects).unwrap();
        server = poll_fn(|cx| reply.poll_send(sender, objects, cx))
            .await
            .unwrap();
    }
}

async fn drive(
    mut fetch: BodyFetch<'_, '_>,
    receiver: &mut Session,
    objects: &mut Objects,
    fail_publication: bool,
) -> (usize, usize) {
    let mut exchanges = 0;
    let mut discarded = 0;
    let mut failed = false;
    loop {
        match fetch.advance(receiver, objects, &mut Entropy(0x79)) {
            Ok(BodyFetchProgress::NeedsNetwork) => {
                fetch = fetch.exchange().await.unwrap();
                exchanges += 1;
            }
            Ok(BodyFetchProgress::Discarded(_)) => discarded += 1,
            Ok(BodyFetchProgress::Staged(id)) => {
                assert_ne!(
                    receiver.retention().unwrap().object_state(id),
                    resource_core::retention::ObjectState::Present
                );
                if fail_publication && !failed {
                    objects.publication_error = Some(RepositoryError::Unavailable);
                    let before = exchanges;
                    assert!(matches!(
                        fetch.advance(receiver, objects, &mut Entropy(0x7a)),
                        Err(TransportError::Service(IntentError::Repository(
                            RepositoryError::Unavailable
                        )))
                    ));
                    assert_eq!(exchanges, before);
                    failed = true;
                }
            }
            Ok(BodyFetchProgress::Retained(id)) => assert_eq!(
                receiver.retention().unwrap().object_state(id),
                resource_core::retention::ObjectState::Present
            ),
            Ok(BodyFetchProgress::Complete) => break,
            Ok(BodyFetchProgress::WaitingForShared) => {
                panic!("single receiver lost its own transfer")
            }
            Err(error) => panic!("receiver driver failed: {error:?}"),
        }
    }
    assert_eq!(failed, fail_publication);
    fetch.finish(receiver, objects).unwrap();
    (exchanges, discarded)
}

#[tokio::test]
async fn receiver_driver_reuses_indexed_prefix_and_retries_publication_without_network_replay() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"first\0", b"\xffsecond"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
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
        for cached in [false, true] {
            let before = objects.reads.get();
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope(fact.id(), ReplicaBodySelection::Full),
            )
            .await;
            let mut fetch = client
                .begin_fetch(&mut receiver, &mut received, &key, &[])
                .unwrap();
            assert_eq!(fetch.target(), target());
            assert_eq!(fetch.version(), fact.id());
            if !cached {
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut received, &mut NoEntropy)
                        .unwrap(),
                    BodyFetchProgress::NeedsNetwork
                );
                // Another authorized path wins before any Next is sent. The
                // original round authenticates it and releases its old claim.
                receiver
                    .cache_object(&mut received, &body.ordered[0], &mut Entropy(0x76))
                    .unwrap();
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut received, &mut NoEntropy)
                        .unwrap(),
                    BodyFetchProgress::Retained(body.ordered[0].id())
                );
            }
            let ((), (exchanges, discarded)) = tokio::join!(
                serve(server, &sender, &objects),
                drive(fetch, &mut receiver, &mut received, !cached)
            );
            assert_eq!((exchanges, discarded), if cached { (0, 0) } else { (3, 1) });
            assert_eq!(objects.reads.get() - before, if cached { 0 } else { 3 });
        }
        for object in &body.ordered {
            assert_eq!(received.bytes.get(&object.id()), Some(object));
        }
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
        assert_eq!(
            receiver
                .plan_collection(&body.ids())
                .unwrap()
                .objects()
                .len(),
            3
        );
        assert_eq!(
            sender.plan_collection(&body.ids()).unwrap().objects().len(),
            3
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn cancelling_a_claimed_network_owner_allows_an_existing_waiter_to_finish() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"shared ciphertext"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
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
        let selection = scope(fact.id(), ReplicaBodySelection::Full);
        let (server_a, client_a) = open(
            [&a, &b],
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            selection.clone(),
        )
        .await;
        let mut leader = client_a
            .begin_fetch(&mut receiver, &mut received, &key, &[])
            .unwrap();
        assert_eq!(
            leader
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::NeedsNetwork
        );
        for cancel_future in [false, true] {
            let (server_b, client_b) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                selection.clone(),
            )
            .await;
            let mut waiter = client_b
                .begin_fetch(&mut receiver, &mut received, &key, &[])
                .unwrap();
            assert_eq!(
                waiter
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::WaitingForShared
            );
            if cancel_future {
                drop(waiter.wait_for_shared());
            } else {
                waiter.cancel(&mut receiver).unwrap();
            }
            assert!(server_b.receive().await.is_err());
            assert_eq!(
                leader
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::NeedsNetwork
            );
        }
        let (server_b, client_b) = open(
            [&a, &b],
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            selection,
        )
        .await;
        let mut waiter = client_b
            .begin_fetch(&mut receiver, &mut received, &key, &[])
            .unwrap();
        assert_eq!(
            waiter
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::WaitingForShared
        );
        let mut waiting = Box::pin(waiter.wait_for_shared());
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let mut exchange = Box::pin(leader.exchange());
        let request = tokio::select! {
            request = server_a.receive() => request.unwrap().unwrap(),
            _ = &mut exchange => panic!("unexpected reply"),
        };
        drop(exchange);
        drop(request);
        assert_eq!(objects.reads.get(), 0);
        let mut waiter = waiting.await.unwrap();
        assert_eq!(
            waiter
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::NeedsNetwork
        );
        let ((), (exchanges, discarded)) = tokio::join!(
            serve(server_b, &sender, &objects),
            drive(waiter, &mut receiver, &mut received, false),
        );
        assert_eq!((exchanges, discarded), (2, 0));
        assert_eq!(
            receiver
                .plan_collection(&body.ids())
                .unwrap()
                .objects()
                .len(),
            2
        );
        assert_eq!(
            sender.plan_collection(&body.ids()).unwrap().objects().len(),
            2
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn durable_shared_publication_wakes_a_waiter_without_any_duplicate_network_request() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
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
        let selection = scope(fact.id(), ReplicaBodySelection::Full);
        let (server_a, client_a) = open(
            [&a, &b],
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            selection.clone(),
        )
        .await;
        let (server_b, client_b) = open(
            [&a, &b],
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            selection,
        )
        .await;
        let mut leader = client_a
            .begin_fetch(&mut receiver, &mut received, &key, &[])
            .unwrap();
        let mut follower = client_b
            .begin_fetch(&mut receiver, &mut received, &key, &[])
            .unwrap();
        assert_eq!(
            leader
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::NeedsNetwork
        );
        assert_eq!(
            follower
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::WaitingForShared
        );
        let mut waiting = Box::pin(follower.wait_for_shared());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        let (server_a, result) = tokio::join!(
            async {
                let mut reply = server_a
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .prepare_reply(&sender, &objects)
                    .unwrap();
                poll_fn(|cx| reply.poll_send(&sender, &objects, cx))
                    .await
                    .unwrap()
            },
            leader.exchange()
        );
        let mut leader = result.unwrap();
        assert_eq!(
            leader
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::Staged(body.ordered[0].id())
        );
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            leader
                .advance(&mut receiver, &mut received, &mut Entropy(0x7b))
                .unwrap(),
            BodyFetchProgress::Retained(body.ordered[0].id())
        );
        let mut follower = waiting.await.unwrap();
        assert_eq!(
            follower
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::Retained(body.ordered[0].id())
        );
        for mut fetch in [leader, follower] {
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Complete
            );
            fetch.finish(&mut receiver, &received).unwrap();
        }
        assert!(server_a.receive().await.unwrap().is_none());
        assert!(server_b.receive().await.unwrap().is_none());
        assert_eq!(objects.reads.get(), 1);
        assert_eq!(received.bytes.len(), 1);
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn early_completion_and_late_ciphertext_never_complete_the_receiver() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let mut received = Objects::default();
        let body = Body::new(&[b"not yet received"]);
        let fact = body.retain(&mut receiver, &pair.actors[0], vec![]);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
        let key = index();
        for late in [false, true] {
            let selection = scope(fact.id(), ReplicaBodySelection::Full);
            let opening = link
                .begin_body(
                    receiver.kernel().unwrap(),
                    selection.clone(),
                    RESPONSE_BUDGET,
                )
                .unwrap();
            let (client, (mut send, mut recv)) = tokio::join!(opening.open(), async {
                let (send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, RESPONSE_BUDGET).await,
                    selection.to_canonical_bytes()
                );
                (send, recv)
            });
            let mut fetch = client
                .unwrap()
                .begin_fetch(&mut receiver, &mut received, &key, &[])
                .unwrap();
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::NeedsNetwork
            );
            let (result, ()) = tokio::join!(fetch.exchange(), async {
                assert_eq!(raw_read(&mut recv, RESPONSE_BUDGET).await, [0x82, 1, 0]);
                let response = if late {
                    ReplicaBodyResponse::Object(Box::new(body.ordered[0].clone()))
                } else {
                    ReplicaBodyResponse::Complete
                };
                raw_write(&mut send, &response.to_canonical_bytes()).await;
            });
            let mut fetch = result.unwrap();
            if late {
                receiver.lock().unwrap();
            }
            let error = fetch
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap_err();
            if late {
                assert!(matches!(
                    error,
                    TransportError::Service(IntentError::Rule(RuleError::Locked))
                ));
                receiver
                    .unlock(pair.actors[0].subject, &pair.actors[0].device)
                    .unwrap();
                assert!(matches!(
                    fetch.advance(&mut receiver, &mut received, &mut NoEntropy),
                    Err(TransportError::Service(IntentError::Rule(
                        RuleError::StaleGeneration
                    )))
                ));
            } else {
                assert!(matches!(error, TransportError::UnexpectedEnd));
            }
            assert!(fetch.finish(&mut receiver, &received).is_err());
            assert!(received.bytes.is_empty());
        }
        assert_eq!(received.reads.get(), 0);
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn nonmatching_replies_do_not_probe_other_file_cache_membership_or_advance_the_round() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let mut received = Objects::default();
        let body = Body::new(&[b"selected file"]);
        let other = Body::new(&[b"outside this stream scope"]);
        let wrong = &other.ordered[0];
        assert_ne!(wrong.id(), body.ordered[0].id());
        let fact = body.retain(&mut receiver, &pair.actors[0], vec![]);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
        let key = index();
        for indexed in [false, true] {
            if indexed {
                receiver
                    .cache_object(&mut received, wrong, &mut Entropy(0x78))
                    .unwrap();
            }
            let selection = scope(fact.id(), ReplicaBodySelection::Full);
            let opening = link
                .begin_body(
                    receiver.kernel().unwrap(),
                    selection.clone(),
                    RESPONSE_BUDGET,
                )
                .unwrap();
            let (client, (mut send, mut recv)) = tokio::join!(opening.open(), async {
                let (send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, RESPONSE_BUDGET).await,
                    selection.to_canonical_bytes()
                );
                (send, recv)
            });
            let mut fetch = client
                .unwrap()
                .begin_fetch(&mut receiver, &mut received, &key, &[])
                .unwrap();
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::NeedsNetwork
            );
            let reads = received.reads.get();
            let bytes = received.bytes.clone();
            let (result, ()) = tokio::join!(fetch.exchange(), async {
                assert_eq!(raw_read(&mut recv, RESPONSE_BUDGET).await, [0x82, 1, 0]);
                raw_write(
                    &mut send,
                    &ReplicaBodyResponse::Object(Box::new(wrong.clone())).to_canonical_bytes(),
                )
                .await;
            });
            let mut fetch = result.unwrap();
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Discarded(wrong.id())
            );
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::NeedsNetwork
            );
            let (result, ()) = tokio::join!(fetch.exchange(), async {
                assert_eq!(raw_read(&mut recv, RESPONSE_BUDGET).await, [0x82, 1, 0]);
                raw_write(
                    &mut send,
                    &ReplicaBodyResponse::Complete.to_canonical_bytes(),
                )
                .await;
            });
            let mut fetch = result.unwrap();
            assert!(matches!(
                fetch.advance(&mut receiver, &mut received, &mut NoEntropy),
                Err(TransportError::UnexpectedEnd)
            ));
            assert!(fetch.finish(&mut receiver, &received).is_err());
            assert_eq!(received.reads.get(), reads);
            assert_eq!(received.bytes, bytes);
        }
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}
