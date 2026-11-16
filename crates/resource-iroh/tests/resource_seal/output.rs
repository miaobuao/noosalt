use super::*;

#[tokio::test]
async fn blocked_seal_output_wakes_and_cannot_resume_after_lock_or_connection_loss() {
    deadline(async {
        use iroh::endpoint::{QuicTransportConfig, VarInt};
        use std::sync::Arc;
        for lock in [true, false] {
            let config = QuicTransportConfig::builder()
                .stream_receive_window(VarInt::from_u32(64))
                .send_window(128)
                .build();
            let endpoints = [
                TransportEndpoint::bind(builder().transport_config(config.clone()))
                    .await
                    .unwrap(),
                TransportEndpoint::bind(builder().transport_config(config))
                    .await
                    .unwrap(),
            ];
            let actors = [
                Actor::new(10, endpoints[0].id()),
                Actor::new(30, endpoints[1].id()),
            ];
            let (mut sender, manager) = setup(TestRepository::default(), &actors, 0, true);
            let (receiver, _) = setup(TestRepository::default(), &actors, 1, true);
            let mut ids = Vec::new();
            for seed in 1..=8 {
                let fact = file(
                    sender.kernel().unwrap(),
                    &actors[0],
                    ids.last().copied().into_iter().collect(),
                    seed,
                );
                sender
                    .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                    .unwrap();
                ids.push(fact.id());
            }
            change(
                &mut sender,
                &actors[0],
                &manager,
                DomainChange::Seal,
                ids,
                0x64,
            );
            let control = head(&sender);
            let (a, b) = tokio::join!(
                endpoints[0].connect(endpoints[1].addr()),
                endpoints[1].accept()
            );
            let (a, wa) = a.unwrap();
            let (b, wb) = b.unwrap().unwrap();
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = authenticate(
                [a, b],
                &actors,
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;
            let (reply, client) = open(
                [&a, &b],
                &sender,
                receiver.kernel().unwrap(),
                ReplicaResourceSealScope {
                    target: target(),
                    control,
                },
            )
            .await;
            let mut reply = reply.unwrap();
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            assert!(
                reply
                    .poll_send(&sender, &mut Context::from_waker(&waker))
                    .is_pending()
            );
            let before = wakes.count();
            if lock {
                sender.lock().unwrap();
            } else {
                drop(a.observation().close_on_drop());
            }
            assert!(wakes.count() > before);
            assert!(matches!(
                reply.poll_send(&sender, &mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(_))
            ));
            if lock {
                sender.unlock(actors[0].subject, &actors[0].device).unwrap();
            }
            assert!(matches!(
                reply.poll_send(&sender, &mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(TransportError::Finished))
            ));
            assert!(client.receive().await.is_err());
            endpoints[0].close().await;
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
