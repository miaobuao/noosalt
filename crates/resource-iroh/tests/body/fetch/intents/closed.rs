use super::*;

#[tokio::test]
async fn closed_connections_end_shared_waits_before_or_after_first_poll_without_ending_wishes() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"shared work never keeps a dead connection attempt alive"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(fact.id(), ReplicaBodySelection::Full);
        let ids = [
            FETCH,
            FileFetchId::from_bytes([0x92; 32]),
            FileFetchId::from_bytes([0x93; 32]),
        ];
        for id in ids {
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
        let (server, client) = open(
            [&a, &b],
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            scope.clone(),
        )
        .await;
        let mut leader = client
            .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
            .unwrap();
        assert_eq!(
            leader
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::NeedsNetwork
        );
        drop(server);
        let mut waits = Vec::new();
        for (index, id) in ids[1..].iter().enumerate() {
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope.clone(),
            )
            .await;
            let mut waiter = client
                .begin_file_fetch(&mut receiver, &mut received, &handle, *id, &key, &[])
                .unwrap();
            assert_eq!(
                waiter
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::WaitingForShared
            );
            let mut waiting = Box::pin(waiter.wait_for_shared());
            if index == 0 {
                assert!(
                    waiting
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            waits.push(waiting);
            drop(server);
        }
        let before = (
            received.recoveries,
            received.reads.get(),
            received.bytes.len(),
        );
        pair.endpoints[0].close().await;
        wb.await.unwrap();
        for mut waiting in waits {
            assert!(matches!(
                waiting
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(TransportError::Connection(_)))
            ));
        }
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len()
            ),
            before
        );
        for id in ids {
            assert_eq!(
                receiver.file_fetch_status(&handle, id).unwrap().phase,
                FileFetchPhase::Pending
            );
        }
        assert_eq!(receiver.pending_file_fetches(&handle).unwrap().count(), 3);
        drop(leader);
        drop((a, b));
        wa.await.unwrap();
    })
    .await;
}
