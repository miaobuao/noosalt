use std::sync::Arc;

use resource_iroh::FileFetchTurn;
use resource_service::IntentError;

use super::*;

#[tokio::test]
async fn shared_attempts_recheck_hints_and_release_connections_on_original_invalidation() {
    deadline(async {
        for before_poll in [true, false] {
            let pair = Pair::new().await;
            let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
            let fact = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                .unwrap();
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
            let connection = Arc::new(b);
            let observed = Arc::downgrade(&connection);
            let key = index();
            let other = local(&receiver, &pair.actors[0]);
            request(&mut receiver, &other, FETCH, &scope);
            assert!(matches!(
                connection.begin_file_fetch(&receiver, &other, FETCH, &key, RESPONSE_BUDGET),
                Err(TransportError::Rule(RuleError::WrongSubject))
            ));
            assert!(matches!(
                FileFetchTurn {
                    id: FETCH,
                    connection: connection.clone(),
                }
                .begin(&receiver, &other, &key, RESPONSE_BUDGET),
                Err(TransportError::Rule(RuleError::WrongSubject))
            ));
            assert_eq!(
                receiver.file_fetch_status(&other, FETCH).unwrap().phase,
                FileFetchPhase::Pending
            );
            let cancelled = FileFetchId::from_bytes([0x92; 32]);
            request(&mut receiver, &handle, cancelled, &scope);
            let stale = FileFetchTurn {
                id: cancelled,
                connection: connection.clone(),
            };
            receiver
                .cancel_file_fetch(&handle, cancelled, &mut Entropy(0x7c))
                .unwrap();
            assert!(matches!(
                stale.begin(&receiver, &handle, &key, RESPONSE_BUDGET),
                Err(TransportError::Service(IntentError::InvalidFileFetch))
            ));
            let mut fetch = FileFetchTurn {
                id: FETCH,
                connection,
            }
            .begin(&receiver, &handle, &key, RESPONSE_BUDGET)
            .unwrap();
            let mut objects = Objects::default();
            let server = if before_poll {
                None
            } else {
                let (opened, incoming) = tokio::join!(fetch.exchange(), a.accept_resource());
                fetch = opened.unwrap();
                let ResourceIncoming::Metadata(incoming) = incoming.unwrap() else {
                    panic!("expected metadata");
                };
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut objects, &[], &mut NoEntropy)
                        .unwrap(),
                    FileFetchProgress::Progressed
                );
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut objects, &[], &mut NoEntropy)
                        .unwrap(),
                    FileFetchProgress::NeedsNetwork
                );
                Some(incoming.qualify(&sender, &[]).unwrap())
            };
            let mut waiting = Box::pin(fetch.exchange());
            let unanswered = if let Some(server) = server {
                Some(tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut waiting => panic!("the source has not replied"),
                })
            } else {
                None
            };
            assert!(observed.upgrade().is_some());
            receiver.lock().unwrap();
            assert!(matches!(
                waiting.await,
                Err(TransportError::Rule(RuleError::StaleGeneration))
            ));
            assert!(observed.upgrade().is_none());
            assert_eq!(
                (objects.recoveries, objects.reads.get(), objects.bytes.len()),
                (0, 0, 0)
            );
            receiver
                .unlock(pair.actors[1].subject, &pair.actors[1].device)
                .unwrap();
            let handle = local(&receiver, &pair.actors[1]);
            assert_eq!(
                receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                FileFetchPhase::Pending
            );
            drop(unanswered);
            drop(a);
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
