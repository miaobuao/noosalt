#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(not(target_arch = "wasm32"))]

use peer_transport::TransportError;
use protocol_crypto::{CryptoError, DeviceSigner, DeviceSigningPurpose};
use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::replication::{
    DeviceSessionHello, DeviceSessionProof, DeviceSessionTranscript,
};
use protocol_types::{DeviceId, Ed25519Signature, EndpointId, ProtocolProfileId};
use replica_kernel::RuleError;

use crate::support;
use support::*;

#[path = "handshake/invalidated.rs"]
mod invalidated;

struct NoSignature(DeviceId);

#[derive(Clone, Copy)]
enum HelloFault {
    Truncated,
    NonCanonical,
    Role,
    Endpoint,
    Subject,
    Profile,
}

#[derive(Clone, Copy)]
enum ProofFault {
    Signature,
    Transcript,
    Role,
    Suffix,
    Truncated,
    WrongPhase,
}

impl DeviceSigner for NoSignature {
    fn device_id(&self) -> DeviceId {
        self.0
    }

    fn sign_device(
        &self,
        _: DeviceSigningPurpose,
        _: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        panic!("invalid peer hello reached the signing host");
    }
}

#[tokio::test]
async fn revoking_a_watcher_wakes_and_ends_both_owned_handshake_network_phases() {
    use std::future::Future;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    deadline(async {
        for proof_phase in [false, true] {
            let pair = RawPair::new().await;
            let (transport, watcher, raw) = pair.connect().await;
            let watcher = tokio::spawn(watcher);
            let mut hello = Box::pin(pair.begin(transport).exchange_hello());
            let (mut send, mut recv) = tokio::select! {
                streams = raw.accept_bi() => streams.unwrap(),
                _ = &mut hello => panic!("handshake completed without a remote hello"),
            };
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
                watcher.abort();
                assert!(watcher.await.unwrap_err().is_cancelled());
                assert!(wakes.count() > 0);
                assert!(matches!(
                    exchanging
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                ));
            } else {
                assert!(
                    hello
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                watcher.abort();
                assert!(watcher.await.unwrap_err().is_cancelled());
                assert!(wakes.count() > 0);
                assert!(matches!(
                    hello.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                ));
            }
            raw.closed().await;
        }
    })
    .await;
}

#[tokio::test]
async fn malformed_or_substituted_hellos_cannot_reach_device_signing() {
    deadline(async {
        for fault in [
            HelloFault::Truncated,
            HelloFault::NonCanonical,
            HelloFault::Role,
            HelloFault::Endpoint,
            HelloFault::Subject,
            HelloFault::Profile,
        ] {
            let pair = RawPair::new().await;
            let (transport, watcher, raw) = pair.connect().await;
            let watcher = tokio::spawn(watcher);
            let start = pair.begin(transport);
            let mut hello = pair.hello();
            match fault {
                HelloFault::Role => hello.role = hello.role.peer(),
                HelloFault::Endpoint => hello.party.endpoint = EndpointId::from_bytes([0xff; 32]),
                HelloFault::Subject => hello.party.subject = pair.actors[0].subject,
                HelloFault::Profile => hello.profile = ProtocolProfileId::from_bytes([0xff; 32]),
                HelloFault::Truncated | HelloFault::NonCanonical => {}
            }
            let mut encoded = hello.to_canonical_bytes();
            match fault {
                HelloFault::Truncated => {
                    encoded.pop();
                }
                HelloFault::NonCanonical => {
                    encoded.splice(1..2, [0x18, 1]);
                }
                HelloFault::Role
                | HelloFault::Endpoint
                | HelloFault::Subject
                | HelloFault::Profile => {}
            }
            let (received, _streams) = tokio::join!(start.exchange_hello(), async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                send.write_all(&encoded).await.unwrap();
                if matches!(fault, HelloFault::Truncated) {
                    send.finish().unwrap();
                }
                let mut local = [0; 175];
                recv.read_exact(&mut local).await.unwrap();
                (send, recv)
            });
            match fault {
                HelloFault::Truncated => {
                    assert!(matches!(received, Err(TransportError::ReadExact(_))))
                }
                HelloFault::NonCanonical => assert!(matches!(
                    received,
                    Err(TransportError::Decode(DecodeError::NonCanonical))
                )),
                _ => {
                    let expected = if matches!(fault, HelloFault::Subject) {
                        RuleError::WrongSubject
                    } else {
                        RuleError::WrongScope
                    };
                    assert!(matches!(
                        received.unwrap().prove(
                            &pair.kernel,
                            &NoSignature(pair.actors[0].subject.device),
                        ),
                        Err(TransportError::Rule(error)) if error == expected
                    ));
                }
            }
            watcher.await.unwrap();
            raw.closed().await;
        }
    })
    .await;
}

#[tokio::test]
async fn proof_signatures_transcripts_roles_and_exact_stream_end_are_verified() {
    deadline(async {
        for fault in [
            ProofFault::Signature,
            ProofFault::Transcript,
            ProofFault::Role,
            ProofFault::Suffix,
            ProofFault::Truncated,
            ProofFault::WrongPhase,
        ] {
            let pair = RawPair::new().await;
            let (transport, watcher, raw) = pair.connect().await;
            let watcher = tokio::spawn(watcher);
            let hello = pair.hello();
            let (local, (mut send, mut recv, local_hello)) =
                tokio::join!(pair.begin(transport).exchange_hello(), async {
                    let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                    send.write_all(&hello.to_canonical_bytes()).await.unwrap();
                    let mut received = [0; 175];
                    recv.read_exact(&mut received).await.unwrap();
                    let local = DeviceSessionHello::from_canonical_bytes(&received).unwrap();
                    (send, recv, local)
                });
            let local = local
                .unwrap()
                .prove(&pair.kernel, &pair.actors[0].device)
                .unwrap();
            let mut proof = DeviceSessionProof {
                transcript: DeviceSessionTranscript {
                    profile: PROFILE,
                    initiator: local_hello.party,
                    responder: hello.party,
                },
                role: hello.role,
                signature: Ed25519Signature::from_bytes([0; 64]),
            };
            match fault {
                ProofFault::Transcript => proof.transcript.initiator.challenge[0] ^= 1,
                ProofFault::Role => proof.role = proof.role.peer(),
                _ => {}
            }
            proof.signature = pair.actors[1]
                .device
                .sign_device(
                    DeviceSigningPurpose::SessionAuthentication,
                    &proof.body_bytes(),
                )
                .unwrap();
            if matches!(fault, ProofFault::Signature) {
                proof.signature = Ed25519Signature::from_bytes([0; 64]);
            }
            let mut encoded = proof.to_canonical_bytes();
            match fault {
                ProofFault::Suffix => encoded.push(0),
                ProofFault::Truncated => {
                    encoded.pop();
                }
                ProofFault::WrongPhase => encoded = pair.hello().to_canonical_bytes(),
                _ => {}
            }
            let (local, ()) = tokio::join!(local.exchange_proof(), async {
                send.write_all(&encoded).await.unwrap();
                send.finish().unwrap();
                // The tested side may close after rejecting our bytes.
                let _ = recv.read_to_end(385).await;
            });
            match fault {
                ProofFault::Signature => assert!(matches!(
                    local.unwrap().finish(&pair.kernel),
                    Err(TransportError::Rule(RuleError::Crypto(
                        CryptoError::InvalidSignature
                    )))
                )),
                ProofFault::Transcript | ProofFault::Role => assert!(matches!(
                    local.unwrap().finish(&pair.kernel),
                    Err(TransportError::Rule(RuleError::WrongScope))
                )),
                ProofFault::Suffix => assert!(matches!(local, Err(TransportError::ReadToEnd(_)))),
                ProofFault::Truncated | ProofFault::WrongPhase => {
                    assert!(matches!(local, Err(TransportError::Decode(_))))
                }
            }
            watcher.await.unwrap();
            raw.closed().await;
        }
    })
    .await;
}

#[tokio::test]
async fn cancelling_a_polled_exchange_closes_even_when_the_peer_keeps_its_streams_alive() {
    deadline(async {
        let pair = RawPair::new().await;
        for phase in 0..2 {
            let (transport, watcher, raw) = pair.connect().await;
            let watcher = tokio::spawn(watcher);
            let start = pair.begin(transport);
            if phase == 0 {
                let exchange = tokio::spawn(start.exchange_hello());
                let (_send, mut recv) = raw.accept_bi().await.unwrap();
                let mut hello = [0; 175];
                recv.read_exact(&mut hello).await.unwrap();
                exchange.abort();
                assert!(matches!(exchange.await, Err(error) if error.is_cancelled()));
            } else {
                let (local, (_send, mut recv)) = tokio::join!(start.exchange_hello(), async {
                    let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                    send.write_all(&pair.hello().to_canonical_bytes())
                        .await
                        .unwrap();
                    let mut hello = [0; 175];
                    recv.read_exact(&mut hello).await.unwrap();
                    (send, recv)
                });
                let proof = local
                    .unwrap()
                    .prove(&pair.kernel, &pair.actors[0].device)
                    .unwrap();
                let exchange = tokio::spawn(proof.exchange_proof());
                recv.read_to_end(385).await.unwrap();
                exchange.abort();
                assert!(matches!(exchange.await, Err(error) if error.is_cancelled()));
            }
            watcher.await.unwrap();
            raw.closed().await;
        }
    })
    .await;
}
