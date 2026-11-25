#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(not(target_arch = "wasm32"))]

use peer_transport::{ALPN, TransportError};
use protocol_types::codec::WireValue;
use protocol_types::replication::{DeviceSessionHello, DeviceSessionProof, SessionRole};
use protocol_types::{AccessDomainId, EndpointId, ProtocolProfileId, ResourceId, ResourceRef};
use replica_kernel::RuleError;

use crate::support;
use support::*;

#[path = "transport/invalidated.rs"]
mod invalidated;

#[path = "transport/incoming.rs"]
mod incoming;

#[tokio::test]
async fn real_tls_endpoints_and_directions_drive_the_original_device_state_machine() {
    deadline(async {
        let pair = Pair::new().await;
        for endpoint in &pair.endpoints {
            let addr = endpoint.addr();
            assert!(addr.ip_addrs().next().is_some());
            assert!(addr.ip_addrs().all(|addr| addr.ip().is_loopback()));
        }
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        assert_eq!(a.local_endpoint(), pair.endpoints[0].id());
        assert_eq!(a.peer_endpoint(), pair.endpoints[1].id());
        assert_eq!(a.role(), SessionRole::Initiator);
        assert_eq!(b.local_endpoint(), pair.endpoints[1].id());
        assert_eq!(b.peer_endpoint(), pair.endpoints[0].id());
        assert_eq!(b.role(), SessionRole::Responder);
        let [a, b] = pair.authenticate([a, b]).await;
        for (index, link) in [&a, &b].into_iter().enumerate() {
            let kernel = &pair.kernels[index];
            assert_eq!(
                kernel.check_device_session(link.session(), link.observation()),
                Ok(pair.actors[1 - index].subject)
            );
            assert!(matches!(
                kernel.open_replica_intake(
                    link.session(),
                    link.observation(),
                    ResourceRef {
                        domain: AccessDomainId::from_bytes([1; 32]),
                        resource: ResourceId::from_bytes([2; 32]),
                    }
                ),
                Err(RuleError::NotAuthorized)
            ));
        }
        // Closing a wrapper, not just a raw test observation, reaches the
        // peer's weak monitor and invalidates its still-owned device session.
        drop(a);
        wa.await.unwrap();
        wb.await.unwrap();
        assert_eq!(
            pair.kernels[1].check_device_session(b.session(), b.observation()),
            Err(RuleError::StaleGeneration)
        );
    })
    .await;
}

#[tokio::test]
async fn rejected_expected_endpoint_consumes_no_challenge_entropy() {
    deadline(async {
        let pair = Pair::new().await;
        let wrong = Actor::new(30, EndpointId::from_bytes([0xff; 32]));
        assert_eq!(wrong.subject, pair.actors[1].subject);
        let kernel = kernel(&[&pair.actors[0], &wrong], 0x71);
        let [(a, _wa), (_b, _wb)] = pair.connect().await;
        assert!(matches!(
            a.begin_device_session(
                &kernel,
                &pair.actors[0].caller(&kernel),
                PROFILE,
                wrong.subject,
                &mut NoEntropy,
            ),
            Err(TransportError::Rule(RuleError::WrongScope))
        ));
    })
    .await;
}

#[tokio::test]
async fn unpolled_and_cancelled_watchers_fail_closed_without_closing_unrelated_links() {
    deadline(async {
        let pair = Pair::new().await;
        let [(old, old_watch), (_peer, _peer_watch)] = pair.connect().await;
        drop(old_watch);
        assert!(matches!(
            old.begin_device_session(
                &pair.kernels[0],
                &pair.actors[0].caller(&pair.kernels[0]),
                PROFILE,
                pair.actors[1].subject,
                &mut NoEntropy,
            ),
            Err(TransportError::Rule(RuleError::StaleGeneration))
        ));

        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = pair.authenticate([a, b]).await;
        wa.abort();
        assert!(wa.await.unwrap_err().is_cancelled());
        assert_eq!(
            pair.kernels[0].check_device_session(a.session(), a.observation()),
            Err(RuleError::StaleGeneration)
        );
        // Revoking our local observation is not a false claim that the peer
        // has observed a network close or lost its own local qualification.
        assert!(
            pair.kernels[1]
                .check_device_session(b.session(), b.observation())
                .is_ok()
        );
        drop(a);
        wb.await.unwrap();

        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = pair.authenticate([a, b]).await;
        assert!(
            pair.kernels[0]
                .check_device_session(a.session(), a.observation())
                .is_ok()
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn observation_revocation_wakes_resource_accept_and_prevents_unpolled_stream_opening() {
    use std::future::Future;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    use protocol_types::replication::ReplicaMetadataScope;

    deadline(async {
        let pair = Pair::new().await;
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = pair.authenticate([a, b]).await;
        let opening = a
            .begin_metadata(
                &pair.kernels[0],
                ReplicaMetadataScope::Facts {
                    target: ResourceRef {
                        domain: AccessDomainId::from_bytes([1; 32]),
                        resource: ResourceId::from_bytes([2; 32]),
                    },
                },
                128,
            )
            .unwrap();
        let mut opening = Box::pin(opening.open());
        let mut accepting = Box::pin(a.accept_replica());
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(
            accepting
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        wa.abort();
        assert!(wa.await.unwrap_err().is_cancelled());
        assert!(wakes.count() > 0);
        assert!(matches!(
            accepting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
        ));
        assert!(matches!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
        ));
        assert!(
            pair.kernels[1]
                .check_device_session(b.session(), b.observation())
                .is_ok()
        );
        drop((accepting, opening));
        drop((a, b));
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn decoded_handshake_outputs_still_require_the_current_kernel() {
    deadline(async {
        for phase in 0..2 {
            let mut pair = Pair::new().await;
            let [(a, _wa), (b, _wb)] = pair.connect().await;
            let starts = pair.begin([a, b]);
            if phase == 0 {
                let [hello, _peer] = exchange_hellos(starts).await;
                pair.kernels[0].lock().unwrap();
                pair.kernels[0]
                    .unlock(pair.actors[0].subject, &pair.actors[0].device)
                    .unwrap();
                assert!(matches!(
                    hello.prove(&pair.kernels[0], &pair.actors[0].device),
                    Err(TransportError::Rule(RuleError::StaleGeneration))
                ));
            } else {
                let hellos = exchange_hellos(starts).await;
                let [proof, _peer] = exchange_proofs(pair.prove(hellos)).await;
                pair.kernels[0].lock().unwrap();
                pair.kernels[0]
                    .unlock(pair.actors[0].subject, &pair.actors[0].device)
                    .unwrap();
                assert!(matches!(
                    proof.finish(&pair.kernels[0]),
                    Err(TransportError::Rule(RuleError::StaleGeneration))
                ));
            }
        }
    })
    .await;
}

#[tokio::test]
async fn cancelling_an_unpolled_exchange_drops_its_transport_and_releases_the_weak_watcher() {
    deadline(async {
        let pair = Pair::new().await;
        for phase in 0..2 {
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let starts = pair.begin([a, b]);
            if phase == 0 {
                let [a, _b] = starts;
                drop(a.exchange_hello());
            } else {
                let hellos = exchange_hellos(starts).await;
                let [a, _b] = pair.prove(hellos);
                drop(a.exchange_proof());
            }
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn different_protocol_profiles_are_rejected_in_the_existing_proof_gate() {
    deadline(async {
        let pair = Pair::new().await;
        let [(a, _wa), (b, _wb)] = pair.connect().await;
        let a = a
            .begin_device_session(
                &pair.kernels[0],
                &pair.actors[0].caller(&pair.kernels[0]),
                PROFILE,
                pair.actors[1].subject,
                &mut Entropy(0x90),
            )
            .unwrap();
        let b = b
            .begin_device_session(
                &pair.kernels[1],
                &pair.actors[1].caller(&pair.kernels[1]),
                ProtocolProfileId::from_bytes([0xff; 32]),
                pair.actors[0].subject,
                &mut Entropy(0xa0),
            )
            .unwrap();
        let [a, b] = exchange_hellos([a, b]).await;
        for (index, hello) in [a, b].into_iter().enumerate() {
            assert!(matches!(
                hello.prove(&pair.kernels[index], &pair.actors[index].device),
                Err(TransportError::Rule(RuleError::WrongScope))
            ));
        }
    })
    .await;
}

#[tokio::test]
async fn endpoint_close_and_reauthentication_keep_the_original_transport_lifetime() {
    deadline(async {
        let pair = Pair::new().await;
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = pair.authenticate([a, b]).await;
        let original_observation = a.observation().close_on_drop();
        // Reuse the real connection, but never clone or reconstruct its
        // observation. The old issuing device session is explicitly dropped.
        let [a, b] = pair
            .authenticate([a.into_transport(), b.into_transport()])
            .await;
        assert!(
            pair.kernels[0]
                .check_device_session(a.session(), a.observation())
                .is_ok()
        );
        drop(original_observation);
        assert_eq!(
            pair.kernels[0].check_device_session(a.session(), a.observation()),
            Err(RuleError::StaleGeneration)
        );
        assert!(
            pair.kernels[1]
                .check_device_session(b.session(), b.observation())
                .is_ok()
        );
        pair.endpoints[0].close().await;
        wa.await.unwrap();
        wb.await.unwrap();
        for (index, link) in [&a, &b].into_iter().enumerate() {
            assert_eq!(
                pair.kernels[index].check_device_session(link.session(), link.observation()),
                Err(RuleError::StaleGeneration)
            );
        }
        assert!(pair.endpoints[0].accept_incoming().await.is_none());
        assert!(pair.endpoints[0].accept().await.unwrap().is_none());
    })
    .await;
}

#[tokio::test]
async fn wrong_alpn_is_refused_before_a_connection_observation_can_escape() {
    deadline(async {
        let server = peer_transport::TransportEndpoint::bind(builder())
            .await
            .unwrap();
        let raw = builder().bind().await.unwrap();
        let (out, incoming) =
            tokio::join!(raw.connect(server.addr(), b"unrelated"), server.accept(),);
        assert!(out.is_err());
        assert!(matches!(incoming, Err(TransportError::Accept(_))));
        // The failed TLS negotiation does not poison future acceptance.
        let (out, incoming) = tokio::join!(raw.connect(server.addr(), ALPN), server.accept());
        let raw_connection = out.unwrap();
        let incoming = incoming.unwrap().unwrap();
        assert_eq!(incoming.0.peer_endpoint().as_bytes(), raw.id().as_bytes());
        assert_eq!(
            raw_connection.remote_id().as_bytes(),
            server.id().as_bytes()
        );
    })
    .await;
}

// The network framing relies on the fixed schema, not a second wire encoder.
#[test]
fn hello_and_proof_have_fixed_canonical_lengths_for_both_roles() {
    use protocol_types::replication::{DeviceSessionTranscript, SessionParty};
    use protocol_types::{DeviceId, Ed25519Signature, Subject, UserId};

    for byte in [0, 0x80, 0xff] {
        let party = SessionParty {
            subject: Subject {
                user: UserId::from_bytes([byte; 32]),
                device: DeviceId::from_bytes([byte; 32]),
            },
            endpoint: EndpointId::from_bytes([byte; 32]),
            challenge: [byte; 32],
        };
        for role in [SessionRole::Initiator, SessionRole::Responder] {
            let hello = DeviceSessionHello {
                profile: PROFILE,
                role,
                party: party.clone(),
            };
            assert_eq!(hello.to_canonical_bytes().len(), 175);
            let proof = DeviceSessionProof {
                transcript: DeviceSessionTranscript {
                    profile: PROFILE,
                    initiator: party.clone(),
                    responder: party.clone(),
                },
                role,
                signature: Ed25519Signature::from_bytes([byte; 64]),
            };
            assert_eq!(proof.to_canonical_bytes().len(), 385);
        }
    }
}

#[tokio::test]
async fn peer_link_multiplexes_peer_caps_blind_depot_member_channel_and_realtime_crdt() {
    use peer_transport::{
        MAX_REALTIME_CRDT_FRAME_BYTES, ReplicaIncoming, call_blind_mailbox, exchange_peer_caps,
        send_member_channel_frame, send_realtime_crdt_frame,
    };
    use protocol_types::blind_mailbox::{
        BlindEnvelopeId, BlindMailboxRequestV1, BlindMailboxResponseV1, BlindRejectReason,
        PeerCapsV1, StorageClass,
    };
    use protocol_types::conversation::MemberChannelFrameV1;

    deadline(async {
        let pair = Pair::new().await;
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = pair.authenticate([a, b]).await;

        let target = ResourceRef {
            domain: AccessDomainId::from_bytes([0x51; 32]),
            resource: ResourceId::from_bytes([0x52; 32]),
        };
        let envelope_id = BlindEnvelopeId::from_bytes([0x61; 32]);
        let mc_frame = MemberChannelFrameV1 {
            parent_domain: target.domain,
            app_id: "com.noosalt.chat".to_owned(),
            channel: "presence".to_owned(),
            sender_subject: pair.actors[0].subject,
            payload: b"hello-channel".to_vec(),
        };
        let rt_bytes = b"realtime-crdt-payload".to_vec();

        let client_fut = async {
            let remote_caps = exchange_peer_caps(
                &a,
                &PeerCapsV1 {
                    storage_class: StorageClass::Durable,
                },
            )
            .await
            .unwrap();
            assert_eq!(remote_caps.storage_class, StorageClass::AlwaysOn);

            let resp =
                call_blind_mailbox(&a, &BlindMailboxRequestV1::FetchEnvelope { envelope_id })
                    .await
                    .unwrap();
            assert_eq!(
                resp,
                BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::NotCustodian,
                }
            );

            send_member_channel_frame(&a, &mc_frame).await.unwrap();
            send_realtime_crdt_frame(&a, target, &rt_bytes)
                .await
                .unwrap();
        };

        let server_fut = async {
            let ReplicaIncoming::PeerCaps(mut caps_inc) = b.accept_replica().await.unwrap() else {
                panic!("expected PeerCaps");
            };
            assert_eq!(
                caps_inc.receive().await.unwrap().storage_class,
                StorageClass::Durable
            );
            caps_inc
                .reply(&PeerCapsV1 {
                    storage_class: StorageClass::AlwaysOn,
                })
                .await
                .unwrap();

            let ReplicaIncoming::BlindDepot(mut bd_inc) = b.accept_replica().await.unwrap() else {
                panic!("expected BlindDepot");
            };
            assert_eq!(
                bd_inc.receive().await.unwrap(),
                Some(BlindMailboxRequestV1::FetchEnvelope { envelope_id })
            );
            bd_inc
                .reply(&BlindMailboxResponseV1::Rejected {
                    reason: BlindRejectReason::NotCustodian,
                })
                .await
                .unwrap();

            let ReplicaIncoming::MemberChannel(mut mc_inc) = b.accept_replica().await.unwrap()
            else {
                panic!("expected MemberChannel");
            };
            assert_eq!(mc_inc.receive().await.unwrap(), Some(mc_frame.clone()));
            mc_inc.finish().unwrap();

            let ReplicaIncoming::RealtimeCrdt(mut rt_inc) = b.accept_replica().await.unwrap()
            else {
                panic!("expected RealtimeCrdt");
            };
            assert_eq!(rt_inc.target(), target);
            assert_eq!(
                rt_inc
                    .receive_frame(MAX_REALTIME_CRDT_FRAME_BYTES)
                    .await
                    .unwrap(),
                Some(rt_bytes.clone())
            );
            rt_inc.finish().unwrap();
        };

        tokio::join!(client_fut, server_fut);
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
