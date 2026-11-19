use std::sync::Arc;

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Change {
    Binding,
    Lock,
    Recovery,
}

#[tokio::test]
async fn original_inventory_qualification_ends_commitment_and_probe_waits_including_empty_snapshots()
 {
    deadline(async {
        for (probe, rooted, change) in [
            (false, false, Change::Binding),
            (true, false, Change::Binding),
            (false, true, Change::Binding),
            (true, true, Change::Binding),
            (true, true, Change::Lock),
            (true, false, Change::Recovery),
        ] {
            let pair = Pair::new().await;
            let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
            let root = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
            sender
                .retain_history_candidate(root.original(), &mut Entropy(0x70))
                .unwrap();
            let child = file(
                sender.kernel().unwrap(),
                &pair.actors[0],
                vec![root.id()],
                2,
            );
            sender
                .retain_history_candidate(child.original(), &mut Entropy(0x71))
                .unwrap();
            if rooted {
                receiver
                    .retain_history_candidate(root.original(), &mut Entropy(0x72))
                    .unwrap();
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
            let (mut server, client) = open(
                [&a, &b],
                &sender,
                &receiver,
                inventory_scope(ResourceKind::File),
            )
            .await;
            let mut fetch = client.begin_reconcile(&receiver, &[]).unwrap();
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Commitment)
            );
            if probe {
                let (next_server, result) = tokio::join!(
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
                server = next_server;
                fetch = result.unwrap();
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    MetadataFetchProgress::Compared
                );
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Probe(
                        InventoryPrefix::root()
                    ))
                );
            }
            let mut exchange = Box::pin(fetch.exchange());
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            let (request, idle) = if change == Change::Lock {
                (None, Some(server))
            } else {
                let request = tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut exchange => panic!("source has not replied"),
                };
                assert!(
                    exchange
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                (Some(request), None)
            };
            if rooted {
                receiver
                    .retain_history_candidate(root.original(), &mut Entropy(0x73))
                    .unwrap();
                receiver
                    .retain_history_candidate(child.original(), &mut Entropy(0x74))
                    .unwrap();
                if change != Change::Lock {
                    assert!(
                        exchange
                            .as_mut()
                            .poll(&mut Context::from_waker(&waker))
                            .is_pending()
                    );
                }
            }
            let before = wakes.count();
            match change {
                Change::Binding => {
                    let incoming = if rooted {
                        file(receiver.kernel().unwrap(), &pair.actors[0], vec![], 3)
                    } else {
                        root
                    };
                    receiver
                        .retain_history_candidate(incoming.original(), &mut Entropy(0x75))
                        .unwrap();
                }
                Change::Lock => receiver.lock().unwrap(),
                Change::Recovery => receiver.recover(&mut Entropy(0x76)).unwrap(),
            }
            if change != Change::Lock {
                assert!(
                    wakes.count() > before,
                    "lost snapshot wake: probe={probe}, rooted={rooted}, {change:?}"
                );
            }
            let state = (
                receiver.kernel().unwrap().control_checkpoint(),
                receiver.kernel().unwrap().retained_fact_count(),
            );
            assert!(matches!(
                exchange
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
            ));
            drop(exchange);
            assert_eq!(
                (
                    receiver.kernel().unwrap().control_checkpoint(),
                    receiver.kernel().unwrap().retained_fact_count()
                ),
                state
            );
            sender
                .kernel()
                .unwrap()
                .check_device_session(a.session(), a.observation())
                .unwrap();
            drop((request, idle));
            drop((a, b));
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
