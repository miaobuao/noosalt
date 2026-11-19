use std::sync::Arc;

use super::*;

#[tokio::test]
async fn revoked_connection_observations_end_owned_network_waits_without_ending_wishes() {
    deadline(async {
        for polled in [false, true] {
            let pair = Pair::new().await;
            let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
            let mut objects = Objects::default();
            let mut received = Objects::default();
            let body = Body::new(&[b"an unresponsive source must not retain a revoked attempt"]);
            body.cache(&mut sender, &mut objects);
            let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
            receiver
                .retain_history_candidate(fact.original(), &mut Entropy(0x75))
                .unwrap();
            let root = &body.ordered[0];
            receiver
                .cache_object(&mut received, root, &mut Entropy(0x76))
                .unwrap();
            let root_id = CanonicalSet::new(vec![root.id()]);
            let handle = local(&receiver, &pair.actors[1]);
            let scope = scope(fact.id(), ReplicaBodySelection::Full);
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
            let key = index();
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope,
            )
            .await;
            let mut fetch = client
                .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
                .unwrap();
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Retained(root.id())
            );
            assert_eq!(
                fetch
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::NeedsNetwork
            );
            assert!(matches!(
                receiver.plan_collection(&root_id),
                Err(IntentError::Retention(replica_kernel::retention::RetentionError::IncompleteClosure(id)))
                    if id == body.ordered[1].id()
            ));
            let mut exchange = Box::pin(fetch.exchange());
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            // Keep a real request unanswered, or close before the first poll.
            // Neither case relies on a sleep or a peer response to exit.
            let (unanswered, idle) = if polled {
                let request = tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut exchange => panic!("reply arrived without preparation"),
                };
                assert!(exchange.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
                (Some(request), None)
            } else {
                (None, Some(server))
            };
            let before = (
                received.recoveries,
                received.reads.get(),
                received.bytes.len(),
            );
            wb.abort();
            assert!(wb.await.unwrap_err().is_cancelled());
            if polled {
                assert!(wakes.count() > 0, "revocation did not wake the owned body wait");
            }
            sender
                .kernel()
                .unwrap()
                .check_device_session(a.session(), a.observation())
                .unwrap();
            assert!(matches!(
                exchange
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
            ));
            drop(exchange);
            assert_eq!(
                (
                    received.recoveries,
                    received.reads.get(),
                    received.bytes.len()
                ),
                before
            );
            assert_eq!(
                receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                FileFetchPhase::Pending
            );
            assert_eq!(receiver.plan_collection(&root_id).unwrap().objects().len(), 1);
            drop((unanswered, idle));
            drop((a, b));
            wa.await.unwrap();
        }
    })
    .await;
}
