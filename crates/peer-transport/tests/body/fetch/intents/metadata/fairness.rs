use std::sync::Arc;

use peer_transport::{DeviceSourceQueue, FileFetchAction, FileFetchDriver, FileFetchOutcome};

use super::*;

#[tokio::test]
async fn continuous_changes_yield_to_ready_work_and_scans_without_bypassing_cancellation() {
    deadline(async {
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(
            FactId::from_object_id(ObjectId::from_bytes([0xb1; 32])),
            ReplicaBodySelection::Full,
        );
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
        let source = Arc::new(b);
        let key = index();
        let mut objects = Objects::default();
        let mut driver = FileFetchDriver::new(
            &receiver,
            &handle,
            &key,
            DeviceSourceQueue::new(),
            RESPONSE_BUDGET,
        )
        .unwrap();
        driver
            .insert_source(receiver.kernel().unwrap(), source.clone())
            .unwrap();
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Scan));
        assert!(
            driver
                .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                .unwrap()
                .is_none()
        );
        assert_eq!(driver.waits_mut().len(), 1);

        // Every host turn brings a real journaled arrival and cancellation.
        // The stable wish stays ready; observing it does not open a stream.
        for turn in 0..17u8 {
            let mut bytes = [0xa3; 32];
            bytes[0] = turn;
            let transient = FileFetchId::from_bytes(bytes);
            request(&mut receiver, &handle, transient, &scope);
            receiver
                .cancel_file_fetch(&handle, transient, &mut Entropy(0x7b))
                .unwrap();
            let action = driver.next().await;
            match turn % 4 {
                0 | 2 => {
                    assert!(matches!(action, FileFetchAction::Changed));
                    assert!(
                        driver
                            .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                            .unwrap()
                            .is_none()
                    );
                }
                1 => {
                    let FileFetchAction::Ready(ready) = action else {
                        panic!("continuous changes starved ready work");
                    };
                    assert_eq!(ready.id, FETCH);
                    driver.waits_mut().resume(ready.into_result().unwrap());
                }
                3 => {
                    assert!(matches!(action, FileFetchAction::Scan));
                    assert!(
                        driver
                            .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                            .unwrap()
                            .is_none()
                    );
                }
                _ => unreachable!(),
            }
            assert_eq!(driver.waits_mut().len(), 1);
            assert_eq!(receiver.pending_file_fetch_count(&handle).unwrap(), 1);
        }
        // A fresh cancellation is deliberately deferred behind one ready
        // turn. Dispatch must still reject it before entropy or object IO.
        receiver
            .cancel_file_fetch(&handle, FETCH, &mut Entropy(0x7c))
            .unwrap();
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Ready(_)));
        let report = driver
            .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy)
            .unwrap()
            .unwrap();
        assert_eq!(report.id, FETCH);
        assert!(matches!(
            report.into_outcome(),
            FileFetchOutcome::Failed {
                error: TransportError::Service(IntentError::InvalidFileFetch),
                attempt: Some(_),
            }
        ));
        let action = driver.next().await;
        assert!(matches!(action, FileFetchAction::Changed));
        assert!(
            driver
                .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                .unwrap()
                .is_none()
        );
        assert!(driver.waits_mut().is_empty());
        assert_eq!(objects.reads.get(), 0);
        assert_eq!(objects.recoveries, 0);
        assert!(objects.bytes.is_empty());
        drop((driver, source, a));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn continuous_changes_preserve_every_wish_source_pair() {
    deadline(async {
        let endpoints = [
            peer_transport::TransportEndpoint::bind(builder())
                .await
                .unwrap(),
            peer_transport::TransportEndpoint::bind(builder())
                .await
                .unwrap(),
            peer_transport::TransportEndpoint::bind(builder())
                .await
                .unwrap(),
        ];
        let actors = [
            Actor::new(10, endpoints[0].id()),
            Actor::new(30, endpoints[1].id()),
            Actor::new(50, endpoints[2].id()),
        ];
        let (mut receiver, _) = setup(TestRepository::default(), &actors, 1, true);
        let handle = local(&receiver, &actors[1]);
        let ids = [FETCH, FileFetchId::from_bytes([0x94; 32])];
        let scope = scope(
            FactId::from_object_id(ObjectId::from_bytes([0xb1; 32])),
            ReplicaBodySelection::Full,
        );
        for id in ids {
            request(&mut receiver, &handle, id, &scope);
        }
        let mut sources = DeviceSourceQueue::new();
        let mut peers = Vec::new();
        let mut watchers = Vec::new();
        let mut connections = Vec::new();
        for source in [0, 2] {
            let (sender, _) = setup(TestRepository::default(), &actors, source, true);
            let (out, incoming) = tokio::join!(
                endpoints[source].connect(endpoints[1].addr()),
                endpoints[1].accept(),
            );
            let (a, wa) = out.unwrap();
            let (b, wb) = incoming.unwrap().unwrap();
            watchers.push(tokio::spawn(wa));
            watchers.push(tokio::spawn(wb));
            let [a, b] = authenticate_peers(
                [a, b],
                [&actors[source], &actors[1]],
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;
            peers.push(a);
            let connection = Arc::new(b);
            sources
                .insert(receiver.kernel().unwrap(), connection.clone())
                .unwrap();
            connections.push(connection);
        }
        let key = index();
        let mut objects = Objects::default();
        let mut driver =
            FileFetchDriver::new(&receiver, &handle, &key, sources, RESPONSE_BUDGET).unwrap();
        let mut visited = [[false; 2]; 2];
        // Thirty-two observations cover a full two-by-two sweep and ready FIFO.
        // Every observation faces a newly committed change. Keep the ready
        // owners admitted so repeated pairs cannot disguise missing pairs.
        for position in 0..32u8 {
            let mut bytes = [0xa4; 32];
            bytes[0] = position;
            let transient = FileFetchId::from_bytes(bytes);
            request(&mut receiver, &handle, transient, &scope);
            receiver
                .cancel_file_fetch(&handle, transient, &mut Entropy(0x7b))
                .unwrap();
            let action = driver.next().await;
            if let FileFetchAction::Ready(ready) = action {
                let wish = ids.iter().position(|id| *id == ready.id).unwrap();
                let source = connections
                    .iter()
                    .position(|connection| std::ptr::eq(&**connection, ready.connection()))
                    .unwrap();
                visited[wish][source] = true;
                driver.waits_mut().resume(ready.into_result().unwrap());
            } else {
                assert!(
                    driver
                        .advance(action, &mut receiver, &mut objects, &[], &mut NoEntropy,)
                        .unwrap()
                        .is_none()
                );
            }
        }
        assert_eq!(driver.waits_mut().len(), 4, "a source sweep lost a wish");
        assert_eq!(visited, [[true; 2]; 2]);
        assert_eq!(objects.reads.get(), 0);
        assert_eq!(objects.recoveries, 0);
        assert!(objects.bytes.is_empty());
        drop((driver, connections, peers));
        for watcher in watchers {
            watcher.await.unwrap();
        }
    })
    .await;
}
