use std::sync::Arc;

use resource_iroh::{DeviceSourceQueue, FileFetchAttempts, FileFetchSchedule, FileFetchTurn};
use resource_repository::{FileObjectRepository, SqliteRepository};
use resource_service::IntentError;

use super::*;

#[tokio::test]
async fn automatic_acquisition_reopens_the_sqlite_wish_and_file_cache_after_a_published_prefix() {
    deadline(async {
        let pair = Pair::new().await;
        let scratch = Scratch::new();
        let journal = scratch.0.join("receiver.sqlite");
        let cache = scratch.0.join("objects");
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(
            SqliteRepository::create(&journal).unwrap(),
            &pair.actors,
            1,
            true,
        );
        let mut objects = Objects::default();
        let mut received = FileObjectRepository::create(&cache, STORE).unwrap();
        let body = Body::new(&[b"resume\0the original encrypted bytes"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        let scope = scope(fact.id(), ReplicaBodySelection::Full);
        let handle = local(&receiver, &pair.actors[1]);
        request(&mut receiver, &handle, FETCH, &scope);
        let key = index();
        let mut recovery_entropy = Entropy(0xf5);

        for attempt in 0..2 {
            let handle = local(&receiver, &pair.actors[1]);
            let pending = receiver.next_file_fetch(&handle).unwrap().unwrap();
            assert_eq!((pending.id, pending.intent.version), (FETCH, fact.id()));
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
            let mut sources = DeviceSourceQueue::new();
            sources
                .insert(receiver.kernel().unwrap(), connection.clone())
                .unwrap();
            let mut schedule = FileFetchSchedule::new(&handle, sources);
            let turn = schedule.next(&mut receiver).unwrap().unwrap();
            assert_eq!(turn.id, FETCH);
            let attempts = FileFetchAttempts::new(&handle);
            let mut fetch = attempts
                .begin(turn, &receiver, &key, RESPONSE_BUDGET)
                .unwrap()
                .unwrap();
            // Neither the queue nor an external connection owner is needed
            // across metadata/body handoff or consuming network waits.
            assert!(schedule.remove(&connection));
            drop((schedule, connection));
            assert!(observed.upgrade().is_some());
            let ((server, exchanges), status) = tokio::join!(
                async {
                    let ResourceIncoming::Metadata(incoming) = a.accept_resource().await.unwrap()
                    else {
                        panic!("expected the original metadata phase");
                    };
                    serve_metadata(incoming.qualify(&sender, &[]).unwrap(), &sender).await;
                    let incoming = accept_body(&a).await.unwrap();
                    assert_eq!(incoming.scope(), &scope);
                    let mut server = incoming
                        .qualify(&mut sender, &mut objects, &key, &[])
                        .unwrap();
                    let mut exchanges = 0;
                    loop {
                        let request = match server.receive().await {
                            Ok(Some(request)) => request,
                            Ok(None) => break,
                            // Completion releases the receiver's last connection
                            // owner; its close may arrive before the stream FIN.
                            Err(TransportError::Connection(
                                iroh::endpoint::ConnectionError::ApplicationClosed(_),
                            )) if attempt == 1 => break,
                            Err(error) => panic!("unexpected source receive error: {error:?}"),
                        };
                        let mut reply = prepare(request, &sender, &objects);
                        server = poll_fn(|cx| reply.poll_send(&sender, &objects, cx))
                            .await
                            .unwrap();
                        exchanges += 1;
                        if attempt == 0 {
                            return (Some(server), exchanges);
                        }
                    }
                    (None, exchanges)
                },
                async {
                    loop {
                        match fetch
                            .advance(&mut receiver, &mut received, &[], &mut Entropy(0x78))
                            .unwrap()
                        {
                            FileFetchProgress::NeedsNetwork => {
                                fetch = fetch.exchange().await.unwrap();
                            }
                            FileFetchProgress::WaitingForShared => {
                                panic!("a single attempt cannot lose its own transfer");
                            }
                            FileFetchProgress::Body(BodyFetchProgress::Retained(id))
                                if attempt == 0 =>
                            {
                                assert_eq!(id, body.ordered[0].id());
                                drop(fetch);
                                return None;
                            }
                            FileFetchProgress::Body(BodyFetchProgress::Staged(id)) => {
                                assert_eq!(id, body.ordered[attempt].id());
                            }
                            FileFetchProgress::Body(BodyFetchProgress::Retained(_))
                            | FileFetchProgress::Metadata(MetadataFetchProgress::Retained(_))
                            | FileFetchProgress::Progressed => {}
                            FileFetchProgress::Complete => {
                                assert_eq!(attempt, 1);
                                let connection = observed.upgrade().unwrap();
                                let status = fetch
                                    .finish(&mut receiver, &received, &mut Entropy(0x7a))
                                    .unwrap();
                                // Finish releases admission. A retry reaches
                                // the durable terminal-state check, not None.
                                assert!(matches!(
                                    attempts.begin(
                                        FileFetchTurn {
                                            id: FETCH,
                                            connection
                                        },
                                        &receiver,
                                        &key,
                                        RESPONSE_BUDGET,
                                    ),
                                    Err(TransportError::Service(IntentError::InvalidFileFetch))
                                ));
                                return Some(status);
                            }
                            other => panic!("unexpected persistent attempt step: {other:?}"),
                        }
                    }
                }
            );
            assert!(observed.upgrade().is_none());
            // The second connection transmits only the missing chunk: its
            // original receiver authenticates the persisted root from disk.
            assert_eq!(exchanges, 1);
            if let Some(server) = server {
                assert!(server.receive().await.is_err());
            }
            let expected = if attempt == 0 {
                assert!(status.is_none());
                assert!(received.read(body.ordered[1].id()).unwrap().is_none());
                FileFetchPhase::Pending
            } else {
                assert_eq!(status.unwrap().phase, FileFetchPhase::Acquired);
                FileFetchPhase::Acquired
            };
            assert_eq!(
                receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                expected
            );
            drop(a);
            wa.await.unwrap();
            wb.await.unwrap();

            drop(receiver.into_repository());
            drop(received);
            receiver = ResourceSession::open(
                SqliteRepository::open(&journal).unwrap(),
                STORE,
                store_key(),
                &mut recovery_entropy,
            )
            .unwrap();
            received = FileObjectRepository::open(&cache).unwrap();
            assert!(receiver.file_fetch_status(&handle, FETCH).is_err());
            let handle = local(&receiver, &pair.actors[1]);
            let status = receiver.file_fetch_status(&handle, FETCH).unwrap();
            assert_eq!(status.phase, expected);
            assert_eq!(
                (
                    status.intent.target,
                    status.intent.version,
                    &status.intent.selection
                ),
                (scope.target, scope.version, &scope.selection)
            );
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
            for original in &body.ordered[..=attempt] {
                assert_eq!(
                    received.read(original.id()).unwrap().as_ref(),
                    Some(original)
                );
            }
        }
        let handle = local(&receiver, &pair.actors[1]);
        assert!(receiver.next_file_fetch(&handle).unwrap().is_none());
    })
    .await;
}
