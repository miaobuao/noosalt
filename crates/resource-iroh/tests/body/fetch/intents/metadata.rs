use resource_iroh::{MetadataClient, MetadataFetch, MetadataFetchProgress, MetadataServer};
use resource_types::replication::{ReplicaMetadataRequest, ReplicaMetadataScope};

use super::*;

#[path = "metadata/invalidated.rs"]
mod invalidated;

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
    let (client, incoming) = tokio::join!(opening.open(), links[0].accept_resource());
    let ResourceIncoming::Metadata(incoming) = incoming.unwrap() else {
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
        let (client, incoming) = tokio::join!(inventory.open(), a.accept_resource());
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
        let (server, client) = open_metadata([&a, &b], &sender, &receiver).await;
        let fetch = client.begin_file_fetch(&receiver, &handle, FETCH).unwrap();
        let ((), requested) = tokio::join!(
            serve_metadata(server, &sender),
            drive_metadata(fetch, &mut receiver, &handle)
        );
        assert_eq!(requested, vec![head.id(), root.id()]);
        assert!(!requested.contains(&later.id()));
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len()
            ),
            (0, 0, 0)
        );

        let key = index();
        let (server, client) =
            open([&a, &b], &mut sender, &mut objects, &receiver, &key, scope).await;
        let fetch = client
            .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
            .unwrap();
        let ((), status) = tokio::join!(serve(server, &sender, &objects), async {
            let fetch = complete(fetch, &mut receiver, &mut received).await;
            finish(fetch, &mut receiver, &received, &handle)
        });
        assert_eq!(
            (status.id, status.intent.version, status.phase),
            (FETCH, head.id(), FileFetchPhase::Acquired)
        );
        assert_eq!(status.intent.selection, ReplicaBodySelection::Range(0..2));
        assert_eq!(received.bytes.len(), 2);
        assert!(!received.bytes.contains_key(&body.ordered[2].id()));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
