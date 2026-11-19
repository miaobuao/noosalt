use super::*;

#[tokio::test]
async fn cancelling_pending_stream_operations_never_reuses_a_partial_exchange() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let fact = large_directory(&mut sender, &pair.actors[0]);
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let scope = ReplicaMetadataScope::Facts { target: target() };
        // Before the first poll, no stream is opened or consumed.
        drop(
            b.begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
                .unwrap()
                .open(),
        );
        drop(accept_metadata(&a));
        for operation in 0..2 {
            let (server, client) = open([&a, &b], &sender, &receiver, scope).await;
            if operation == 0 {
                let mut receive = Box::pin(server.receive());
                assert!(
                    receive
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                drop(receive);
                assert!(
                    client
                        .exchange(ReplicaMetadataRequest::Fact(fact.id()))
                        .await
                        .is_err()
                );
            } else {
                let response = client.exchange(ReplicaMetadataRequest::Fact(fact.id()));
                let mut response = pin!(response);
                let request = tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut response => panic!("unexpected reply"),
                };
                // Cancellation before any write must reset the response.
                drop(request.prepare_reply(&sender).unwrap());
                assert!(response.await.is_err());
            }
        }
        // A separate new stream still works on the same live device link.
        let (server, client) = open([&a, &b], &sender, &receiver, scope).await;
        let (server, client, response) = exchange(
            &sender,
            server,
            client,
            ReplicaMetadataRequest::Fact(fact.id()),
        )
        .await;
        assert_eq!(
            response,
            ReplicaMetadataResponse::Fact(Box::new(fact.original().clone()))
        );
        client.finish().unwrap();
        assert!(server.receive().await.unwrap().is_none());
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
