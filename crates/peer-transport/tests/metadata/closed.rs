use std::sync::Arc;

use super::*;

#[tokio::test]
async fn observation_revocation_wakes_metadata_receives_and_unanswered_exchanges() {
    deadline(async {
        for receiving in [false, true] {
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
            let (server, client) = open(
                [&a, &b],
                &sender,
                &receiver,
                ReplicaMetadataScope::Facts { target: target() },
            )
            .await;
            let mut receive = Box::pin(server.receive());
            let mut exchange = Box::pin(client.exchange(ReplicaMetadataRequest::Fact(fact.id())));
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            let unanswered = if receiving {
                assert!(
                    receive
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                None
            } else {
                let request = tokio::select! {
                    request = &mut receive => request.unwrap().unwrap(),
                    _ = &mut exchange => panic!("unprepared metadata reply"),
                };
                assert!(
                    exchange
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                Some(request)
            };
            let (cancelled, other) = if receiving { (wa, wb) } else { (wb, wa) };
            let before = wakes.count();
            cancelled.abort();
            assert!(cancelled.await.unwrap_err().is_cancelled());
            assert!(
                wakes.count() > before,
                "revocation did not wake the network wait"
            );
            if receiving {
                assert!(matches!(
                    receive
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                ));
                receiver
                    .kernel()
                    .unwrap()
                    .check_device_session(b.session(), b.observation())
                    .unwrap();
            } else {
                assert!(matches!(
                    exchange
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                ));
                sender
                    .kernel()
                    .unwrap()
                    .check_device_session(a.session(), a.observation())
                    .unwrap();
            }
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
            drop((receive, exchange, unanswered));
            drop((a, b));
            other.await.unwrap();
        }
    })
    .await;
}
