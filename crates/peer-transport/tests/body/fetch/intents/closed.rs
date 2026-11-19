use std::sync::Arc;

use peer_transport::FileFetchWaits;

use super::*;

#[tokio::test]
async fn closed_connections_end_shared_waits_before_or_after_first_poll_without_ending_wishes() {
    check_shared_wait_closure(true).await;
}

#[tokio::test]
async fn cancelling_the_connection_watcher_ends_shared_waits_without_closing_the_transport() {
    check_shared_wait_closure(false).await;
}

async fn check_shared_wait_closure(close_transport: bool) {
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
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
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
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
            }
            waits.push(waiting);
            drop(server);
        }
        let delay_wakes = Arc::<Wakes>::default();
        let delay_waker = Waker::from(delay_wakes.clone());
        let mut delays = Vec::new();
        for before_poll in [false, true] {
            let attempt = b
                .begin_file_fetch(&receiver, &handle, FETCH, &key, RESPONSE_BUDGET)
                .unwrap();
            let mut queue = FileFetchWaits::new();
            let (timer, wake) = tokio::sync::oneshot::channel::<()>();
            queue.resume_after(attempt, async move {
                wake.await.unwrap();
            });
            if !before_poll {
                assert!(
                    pin!(queue.next())
                        .as_mut()
                        .poll(&mut Context::from_waker(&delay_waker))
                        .is_pending()
                );
            }
            delays.push((queue, timer));
        }
        let before = (
            received.recoveries,
            received.reads.get(),
            received.bytes.len(),
        );
        if close_transport {
            pair.endpoints[0].close().await;
            wb.await.unwrap();
        } else {
            wb.abort();
            assert!(wb.await.unwrap_err().is_cancelled());
            // Only the receiver's trusted observation closed. The peer still
            // has its original live transport and authenticated device session.
            sender
                .kernel()
                .unwrap()
                .check_device_session(a.session(), a.observation())
                .unwrap();
            assert!(matches!(
                receiver
                    .kernel()
                    .unwrap()
                    .check_device_session(b.session(), b.observation()),
                Err(RuleError::StaleGeneration)
            ));
        }
        assert!(
            wakes.count() > 0,
            "closure did not wake the suspended attempt"
        );
        assert!(
            delay_wakes.count() > 0,
            "closure did not wake the suspended timer"
        );
        for (mut queue, timer) in delays {
            let ready = queue.next().await.unwrap();
            assert_eq!(ready.id, FETCH);
            if close_transport {
                assert!(matches!(
                    ready.into_result(),
                    Err(TransportError::Connection(_))
                ));
            } else {
                assert!(matches!(
                    ready.into_result(),
                    Err(TransportError::Rule(RuleError::StaleGeneration))
                ));
            }
            assert!(timer.is_closed());
            assert!(queue.is_empty());
        }
        for mut waiting in waits {
            let result = waiting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            if close_transport {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(TransportError::Connection(_)))
                ));
            } else {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                ));
            }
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
