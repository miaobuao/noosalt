use std::sync::Arc;

use resource_crypto::{CryptoError, EntropySource, EntropyUnavailable};
use resource_iroh::{FileFetchAttempts, FileFetchOutcome, FileFetchTurn};

use super::*;

struct FailedEntropy;

impl EntropySource for FailedEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        Err(EntropyUnavailable)
    }
}

#[tokio::test]
async fn failed_finish_dispatch_does_not_report_acquisition_or_cancel_another_source() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"only the original finish transaction can record acquisition"]);
        body.cache(&mut sender, &mut objects);
        body.cache(&mut receiver, &mut received);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let handle = local(&receiver, &pair.actors[1]);
        request(
            &mut receiver,
            &handle,
            FETCH,
            &scope(fact.id(), ReplicaBodySelection::Full),
        );
        let mut peers = Vec::new();
        let mut watchers = Vec::new();
        for _ in 0..2 {
            let [(a, wa), (b, wb)] = pair.connect().await;
            watchers.extend([tokio::spawn(wa), tokio::spawn(wb)]);
            let [a, b] = authenticate(
                [a, b],
                &pair.actors,
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;
            peers.push((a, Arc::new(b)));
        }
        let [(peer, connection), (spare_peer, spare)] = peers.try_into().ok().unwrap();
        let attempts = FileFetchAttempts::new(&handle);
        let key = index();
        let begin = |connection: &Arc<DeviceConnection>| {
            attempts
                .begin(
                    FileFetchTurn {
                        id: FETCH,
                        connection: connection.clone(),
                    },
                    &receiver,
                    &key,
                    RESPONSE_BUDGET,
                )
                .unwrap()
        };
        let mut waits = FileFetchWaits::new();
        waits.resume(begin(&connection).unwrap());
        let (timer, wake) = tokio::sync::oneshot::channel::<()>();
        waits.resume_after(begin(&spare).unwrap(), async move {
            wake.await.unwrap();
        });
        let ((), ()) = tokio::join!(
            async {
                let ResourceIncoming::Metadata(incoming) = peer.accept_resource().await.unwrap()
                else {
                    panic!("expected metadata");
                };
                serve_metadata(incoming.qualify(&sender, &[]).unwrap(), &sender).await;
                let incoming = accept_body(&peer).await.unwrap();
                let server = incoming
                    .qualify(&mut sender, &mut objects, &key, &[])
                    .unwrap();
                serve(server, &sender, &objects).await;
            },
            async {
                let mut last_retained = false;
                loop {
                    tokio::task::yield_now().await;
                    let ready = waits.next().await.unwrap();
                    assert!(std::ptr::eq(ready.connection(), &*connection));
                    // Cache traversal takes one original step per dispatch;
                    // only the following Complete/finish may need entropy.
                    let report = if last_retained {
                        waits.dispatch(ready, &mut receiver, &mut received, &[], &mut FailedEntropy)
                    } else {
                        waits.dispatch(ready, &mut receiver, &mut received, &[], &mut NoEntropy)
                    };
                    assert_eq!(report.id, FETCH);
                    assert!(std::ptr::eq(report.connection(), &*connection));
                    match report.into_outcome() {
                        FileFetchOutcome::Progressed(progress) => {
                            assert!(!last_retained);
                            last_retained = progress
                                == FileFetchProgress::Body(BodyFetchProgress::Retained(
                                    body.ordered.last().unwrap().id(),
                                ));
                        }
                        FileFetchOutcome::Failed {
                            error:
                                TransportError::Service(IntentError::Crypto(
                                    CryptoError::EntropyUnavailable,
                                )),
                            attempt: None,
                        } => {
                            assert!(last_retained);
                            break;
                        }
                        _ => panic!("dispatch must preserve the original finish failure"),
                    }
                }
            }
        );
        assert_eq!(waits.len(), 1);
        assert!(!timer.is_closed());
        // The unfinished transaction blocks ordinary service access. The
        // failed dispatch must not infer a receipt from its in-memory state.
        assert!(matches!(
            receiver.file_fetch_status(&handle, FETCH),
            Err(IntentError::RecoveryRequired)
        ));
        assert!(matches!(
            waits.cancel_finished(&receiver, &handle),
            Err(IntentError::RecoveryRequired)
        ));
        assert_eq!(waits.len(), 1);
        assert!(!timer.is_closed());
        assert_eq!(waits.cancel(FETCH), 1);
        assert!(timer.is_closed());
        drop((waits, attempts));
        receiver.recover(&mut Entropy(0xe1)).unwrap();
        let handle = local(&receiver, &pair.actors[1]);
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Acquired
        );
        assert_eq!(received.bytes.len(), body.ordered.len());
        drop((peer, connection, spare_peer, spare));
        for watcher in watchers {
            watcher.await.unwrap();
        }
    })
    .await;
}
