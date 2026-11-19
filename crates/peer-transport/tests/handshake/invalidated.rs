use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use super::*;

#[derive(Clone, Copy, Debug)]
enum Change {
    Lock,
    LocalIdentity,
    PeerIdentity,
    Kernel,
}

fn change(pair: &mut RawPair, change: Change) {
    match change {
        Change::Lock => pair.kernel.lock().unwrap(),
        Change::LocalIdentity => pair.actors[0].enroll(&mut pair.kernel, 0x81),
        Change::PeerIdentity => pair.actors[1].enroll(&mut pair.kernel, 0x82),
        Change::Kernel => pair.kernel = kernel(&[&pair.actors[0], &pair.actors[1]], 0x83),
    }
}

fn assert_stale<T>(future: impl Future<Output = Result<T, TransportError>>, change: Change) {
    let mut future = std::pin::pin!(future);
    assert!(
        matches!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
        ),
        "old handshake survived: {change:?}"
    );
}

#[tokio::test]
async fn original_device_qualification_wakes_both_handshake_network_phases_without_a_peer_reply() {
    deadline(async {
        for disturbance in [
            Change::Lock,
            Change::LocalIdentity,
            Change::PeerIdentity,
            Change::Kernel,
        ] {
            for proof_phase in [false, true] {
                let mut pair = RawPair::new().await;
                let (transport, watcher, raw) = pair.connect().await;
                let watcher = tokio::spawn(watcher);
                let mut hello = Box::pin(pair.begin(transport).exchange_hello());
                let (mut send, mut recv) = tokio::select! {
                    streams = raw.accept_bi() => streams.unwrap(),
                    _ = &mut hello => panic!("peer has not sent its hello"),
                };
                let unrelated = Actor::new(50, EndpointId::from_bytes([0x50; 32]));
                pair.kernel
                    .add_identity(
                        replica_kernel::identity::Identity::initialize(
                            &unrelated.genesis,
                            unrelated.subject.user,
                            IDENTITY_PROFILE,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                let wakes = Arc::<Wakes>::default();
                let waker = Waker::from(wakes.clone());
                if proof_phase {
                    let encoded = pair.hello().to_canonical_bytes();
                    send.write_all(&encoded).await.unwrap();
                    let mut received = vec![0; encoded.len()];
                    recv.read_exact(&mut received).await.unwrap();
                    let proof = hello
                        .await
                        .unwrap()
                        .prove(&pair.kernel, &pair.actors[0].device)
                        .unwrap();
                    let mut exchanging = Box::pin(proof.exchange_proof());
                    assert!(
                        exchanging
                            .as_mut()
                            .poll(&mut Context::from_waker(&waker))
                            .is_pending()
                    );
                    let before = wakes.count();
                    unrelated.enroll(&mut pair.kernel, 0x84);
                    assert_eq!(wakes.count(), before, "unrelated identity woke a handshake");
                    assert!(
                        exchanging
                            .as_mut()
                            .poll(&mut Context::from_waker(&waker))
                            .is_pending()
                    );
                    let before = wakes.count();
                    change(&mut pair, disturbance);
                    assert!(
                        wakes.count() > before,
                        "proof wait not woken: {disturbance:?}"
                    );
                    assert_stale(exchanging, disturbance);
                } else {
                    assert!(
                        hello
                            .as_mut()
                            .poll(&mut Context::from_waker(&waker))
                            .is_pending()
                    );
                    let before = wakes.count();
                    unrelated.enroll(&mut pair.kernel, 0x84);
                    assert_eq!(wakes.count(), before, "unrelated identity woke a handshake");
                    assert!(
                        hello
                            .as_mut()
                            .poll(&mut Context::from_waker(&waker))
                            .is_pending()
                    );
                    let before = wakes.count();
                    change(&mut pair, disturbance);
                    assert!(
                        wakes.count() > before,
                        "hello wait not woken: {disturbance:?}"
                    );
                    assert_stale(hello, disturbance);
                }
                // The owned handshake, not its notification, closes the transport.
                watcher.await.unwrap();
                raw.closed().await;
            }
        }
    })
    .await;
}
