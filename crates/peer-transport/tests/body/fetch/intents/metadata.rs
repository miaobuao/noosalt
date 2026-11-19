use peer_transport::{
    FileFetchProgress, FileFetchWaits, MetadataClient, MetadataFetch, MetadataFetchProgress,
    MetadataServer,
};
use protocol_types::replication::{ReplicaMetadataRequest, ReplicaMetadataScope};

use super::*;

#[path = "metadata/backoff.rs"]
mod backoff;
#[path = "metadata/dispatch.rs"]
mod dispatch;
#[path = "metadata/events.rs"]
mod events;
#[path = "metadata/fairness.rs"]
mod fairness;
#[path = "metadata/invalidated.rs"]
mod invalidated;
#[path = "metadata/shared.rs"]
mod shared;
#[path = "metadata/waits.rs"]
mod waits;

#[path = "metadata/seals.rs"]
mod seals;

#[cfg(unix)]
#[path = "metadata/persistence.rs"]
mod persistence;

async fn open_metadata<'c>(
    links: [&'c DeviceConnection; 2],
    sender: &Session,
    receiver: &Session,
) -> (MetadataServer<'c>, MetadataClient<'c>) {
    let opening = links[1]
        .begin_metadata(
            receiver.kernel().unwrap(),
            ReplicaMetadataScope::Facts { target: target() },
            RESPONSE_BUDGET,
        )
        .unwrap();
    let (client, incoming) = tokio::join!(opening.open(), links[0].accept_replica());
    let ReplicaIncoming::Metadata(incoming) = incoming.unwrap() else {
        panic!("expected the original exact-fact stream");
    };
    (incoming.qualify(sender, &[]).unwrap(), client.unwrap())
}

async fn serve_metadata<'c>(mut server: MetadataServer<'c>, sender: &Session) {
    while let Some(request) = server.receive().await.unwrap() {
        let mut reply = request.prepare_reply(sender).unwrap();
        server = poll_fn(|cx| reply.poll_send(sender, cx)).await.unwrap();
    }
}

async fn drive_metadata(
    mut fetch: MetadataFetch<'_>,
    receiver: &mut Session,
    handle: &LocalWorkHandle,
) -> Vec<FactId> {
    let mut requested = Vec::new();
    loop {
        let progress = fetch.advance(receiver, &mut Entropy(0x78)).unwrap();
        assert_eq!(
            receiver.file_fetch_status(handle, FETCH).unwrap().phase,
            FileFetchPhase::Pending
        );
        match progress {
            MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(id)) => {
                requested.push(id);
                fetch = fetch.exchange().await.unwrap();
            }
            MetadataFetchProgress::WaitingDependencies(_) | MetadataFetchProgress::Retained(_) => {}
            MetadataFetchProgress::Complete => break,
            other => panic!("exact metadata wish used an unexpected path: {other:?}"),
        }
    }
    fetch.finish(receiver).unwrap();
    requested
}

#[tokio::test]
async fn one_durable_wish_reopens_missing_metadata_and_then_acquires_only_its_original_body_range()
{
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"chosen\0bytes", b"outside the selected interval"]);
        body.cache(&mut sender, &mut objects);
        let root = body.retain(&mut sender, &pair.actors[0], vec![]);
        let head = body.retain(&mut sender, &pair.actors[0], vec![root.id()]);
        let later = body.retain(&mut sender, &pair.actors[0], vec![head.id()]);
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(head.id(), ReplicaBodySelection::Range(0..2));
        request(&mut receiver, &handle, FETCH, &scope);
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let inventory = b
            .begin_metadata(
                receiver.kernel().unwrap(),
                ReplicaMetadataScope::Inventory {
                    target: target(),
                    kind: ResourceKind::File,
                },
                RESPONSE_BUDGET,
            )
            .unwrap();
        let (client, incoming) = tokio::join!(inventory.open(), a.accept_replica());
        assert!(matches!(
            client.unwrap().begin_file_fetch(&receiver, &handle, FETCH),
            Err(TransportError::WrongProtocol)
        ));
        drop(incoming.unwrap());
        let (server, client) = open_metadata([&a, &b], &sender, &receiver).await;
        let mut fetch = client.begin_file_fetch(&receiver, &handle, FETCH).unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(head.id()))
        );
        let (server, fetch) = tokio::join!(
            async {
                let mut reply = server
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .prepare_reply(&sender)
                    .unwrap();
                poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap()
            },
            fetch.exchange()
        );
        let mut fetch = fetch.unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::WaitingDependencies(head.id())
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        drop(fetch);
        assert!(server.receive().await.is_err());
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();

        let mut receiver = ResourceSession::open(
            receiver.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0xf5),
        )
        .unwrap();
        assert!(receiver.file_fetch_status(&handle, FETCH).is_err());
        let handle = local(&receiver, &pair.actors[1]);
        assert_eq!(
            receiver.next_file_fetch(&handle).unwrap().unwrap().id,
            FETCH
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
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
        let mut fetch = b
            .begin_file_fetch(&receiver, &handle, FETCH, &key, RESPONSE_BUDGET)
            .unwrap();
        assert_eq!(fetch.id(), FETCH);
        let ((), (status, retained)) = tokio::join!(
            async {
                let ReplicaIncoming::Metadata(incoming) = a.accept_replica().await.unwrap() else {
                    panic!("metadata must precede the body");
                };
                serve_metadata(incoming.qualify(&sender, &[]).unwrap(), &sender).await;
                let incoming = accept_body(&a).await.unwrap();
                assert_eq!(incoming.scope(), &scope);
                let server = incoming
                    .qualify(&mut sender, &mut objects, &key, &[])
                    .unwrap();
                serve(server, &sender, &objects).await;
            },
            async {
                let mut retained = Vec::new();
                loop {
                    let progress = fetch
                        .advance(&mut receiver, &mut received, &[], &mut Entropy(0x78))
                        .unwrap();
                    assert_eq!(
                        receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                        FileFetchPhase::Pending
                    );
                    match progress {
                        FileFetchProgress::NeedsNetwork => {
                            fetch = fetch.exchange().await.unwrap();
                        }
                        FileFetchProgress::WaitingForShared => {
                            fetch = fetch.wait_for_shared().await.unwrap();
                        }
                        FileFetchProgress::Metadata(MetadataFetchProgress::Retained(id)) => {
                            retained.push(id);
                            // Retaining metadata never touches the body cache.
                            assert_eq!(
                                (
                                    received.recoveries,
                                    received.reads.get(),
                                    received.bytes.len()
                                ),
                                (0, 0, 0)
                            );
                        }
                        FileFetchProgress::Metadata(
                            MetadataFetchProgress::WaitingDependencies(_),
                        )
                        | FileFetchProgress::Body(_)
                        | FileFetchProgress::Progressed => {}
                        FileFetchProgress::Complete => break,
                        other => panic!("unexpected attempt progress: {other:?}"),
                    }
                }
                let status = fetch
                    .finish(&mut receiver, &received, &mut Entropy(0x7a))
                    .unwrap();
                (status, retained)
            }
        );
        assert_eq!(retained, vec![root.id(), head.id()]);
        assert!(!retained.contains(&later.id()));
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        assert_eq!(
            (status.id, status.intent.version, status.phase),
            (FETCH, head.id(), FileFetchPhase::Acquired)
        );
        assert_eq!(status.intent.selection, ReplicaBodySelection::Range(0..2));
        assert_eq!(received.bytes.len(), 2);
        assert!(!received.bytes.contains_key(&body.ordered[2].id()));

        // A new pending wish over the retained metadata still cannot open a
        // body after cancellation at the handoff. Reuse these connections and
        // ciphertext instead of building another cryptographic fixture.
        let cancelled = FileFetchId::from_bytes([0x92; 32]);
        request(&mut receiver, &handle, cancelled, &scope);
        let mut fetch = b
            .begin_file_fetch(&receiver, &handle, cancelled, &key, RESPONSE_BUDGET)
            .unwrap();
        let (fetch_result, incoming) = tokio::join!(fetch.exchange(), a.accept_replica());
        fetch = fetch_result.unwrap();
        let ReplicaIncoming::Metadata(incoming) = incoming.unwrap() else {
            panic!("expected metadata");
        };
        let server = incoming.qualify(&sender, &[]).unwrap();
        assert_eq!(
            fetch
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::Progressed
        );
        assert_eq!(
            fetch
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::Progressed
        );
        assert!(server.receive().await.unwrap().is_none());
        receiver
            .cancel_file_fetch(&handle, cancelled, &mut Entropy(0x7b))
            .unwrap();
        let before = (
            received.recoveries,
            received.reads.get(),
            received.bytes.len(),
        );
        assert!(matches!(
            fetch.advance(&mut receiver, &mut received, &[], &mut NoEntropy),
            Err(TransportError::Service(IntentError::InvalidFileFetch))
        ));
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len()
            ),
            before
        );
        assert!(matches!(
            fetch.finish(&mut receiver, &received, &mut NoEntropy),
            Err(TransportError::WrongProtocol)
        ));

        let unavailable = FileFetchId::from_bytes([0x93; 32]);
        let missing = FactId::from_object_id(ObjectId::from_bytes([0x94; 32]));
        request(
            &mut receiver,
            &handle,
            unavailable,
            &ReplicaBodyScope {
                target: scope.target,
                version: missing,
                selection: ReplicaBodySelection::Full,
            },
        );
        let fetch = b
            .begin_file_fetch(&receiver, &handle, unavailable, &key, RESPONSE_BUDGET)
            .unwrap();
        let (fetch, incoming) = tokio::join!(fetch.exchange(), a.accept_replica());
        let mut fetch = fetch.unwrap();
        let ReplicaIncoming::Metadata(incoming) = incoming.unwrap() else {
            panic!("expected metadata");
        };
        let server = incoming.qualify(&sender, &[]).unwrap();
        assert_eq!(
            fetch
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::Progressed
        );
        assert_eq!(
            fetch
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::NeedsNetwork
        );
        let (fetch, server) = tokio::join!(fetch.exchange(), async {
            let mut reply = server
                .receive()
                .await
                .unwrap()
                .unwrap()
                .prepare_reply(&sender)
                .unwrap();
            poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap()
        });
        let mut fetch = fetch.unwrap();
        for _ in 0..3 {
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                    .unwrap(),
                FileFetchProgress::Metadata(MetadataFetchProgress::Unavailable(missing))
            );
        }
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len()
            ),
            before
        );
        assert_eq!(
            receiver
                .file_fetch_status(&handle, unavailable)
                .unwrap()
                .phase,
            FileFetchPhase::Pending
        );
        let mut waits = FileFetchWaits::new();
        let (timer, wake) = tokio::sync::oneshot::channel::<()>();
        waits.resume_after(fetch, async move {
            wake.await.unwrap();
        });
        let mut incoming = Box::pin(server.receive());
        for pending in [
            pin!(waits.next())
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            incoming
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
        ] {
            assert!(pending);
        }
        timer.send(()).unwrap();
        let ready = waits.next().await.unwrap();
        assert_eq!(ready.id, unavailable);
        let mut fetch = ready.into_result().unwrap();
        // Finishing the delay does not open the original retry latch.
        assert_eq!(
            fetch
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::Metadata(MetadataFetchProgress::Unavailable(missing))
        );
        assert!(
            incoming
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        fetch.retry_unavailable().unwrap();
        assert_eq!(
            fetch
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::NeedsNetwork
        );
        let (fetch, server) = tokio::join!(fetch.exchange(), async {
            let mut reply = incoming
                .await
                .unwrap()
                .unwrap()
                .prepare_reply(&sender)
                .unwrap();
            poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap()
        });
        let mut fetch = fetch.unwrap();
        assert_eq!(
            fetch
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::Metadata(MetadataFetchProgress::Unavailable(missing))
        );
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len()
            ),
            before
        );
        assert!(waits.is_empty());
        assert!(matches!(
            fetch.finish(&mut receiver, &received, &mut NoEntropy),
            Err(TransportError::WrongProtocol)
        ));
        assert!(server.receive().await.is_err());
        drop(waits);
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
