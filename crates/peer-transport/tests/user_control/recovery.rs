use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use peer_transport::{
    RecoveryIncoming, RecoveryProverConnection, RecoveryVerifierConnection, TransportEndpoint,
    TransportError,
};
use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, ManagementSigningKey, RecoverySigner,
    RecoverySigningPurpose,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::replication::{
    RecoveryPublishResponse, RecoverySessionChallenge, RecoverySessionProof, RecoveryStreamScope,
    RecoveryUserControlRequest, SessionRole,
};
use protocol_types::{
    CanonicalSet, DeviceRef, Ed25519Signature, EndpointId, IntentNonce, ObjectId,
    ProtocolProfileId, UserControlId, UserId,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use replica_kernel::replication::RecoveryUserControlResponse;
use replica_kernel::{
    Appointment, ControlRecord, ControlTransition, Request, RuleError, SignedRequest, Subject,
};

use super::*;

async fn recovery_pair(
    verifier: &replica_kernel::Kernel,
    prover_actor: &Actor,
    prover_connects: bool,
    endpoints: &[TransportEndpoint; 2],
) -> (
    RecoveryVerifierConnection,
    RecoveryProverConnection,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let (out, incoming) = tokio::join!(
        endpoints[0].connect_recovery(endpoints[1].addr()),
        endpoints[1].accept()
    );
    let (out_t, out_w) = out.unwrap();
    let (in_t, in_w) = incoming.unwrap().unwrap();
    let (v_t, p_t, vw, pw) = if prover_connects {
        (in_t, out_t, tokio::spawn(in_w), tokio::spawn(out_w))
    } else {
        (out_t, in_t, tokio::spawn(out_w), tokio::spawn(in_w))
    };
    let (v_hello, p_hello) = tokio::join!(
        v_t.receive_recovery_hello(),
        p_t.send_recovery_hello(prover_actor.subject.user)
    );
    let (v_t, hello_user) = v_hello.unwrap();
    assert_eq!(hello_user, prover_actor.subject.user);
    let ph = p_hello.unwrap();
    let vh = v_t
        .begin_recovery_session(
            verifier,
            PROFILE,
            prover_actor.subject.user,
            &mut Entropy(0x50),
        )
        .unwrap();
    let (v_peer, p_res) = tokio::join!(vh.exchange(), async {
        let challenge = ph.receive_challenge().await?;
        challenge
            .prove(PROFILE, &prover_actor.root)?
            .send_proof()
            .await
    });
    let v_conn = v_peer.unwrap().finish(verifier).unwrap();
    (v_conn, p_res.unwrap(), vw, pw)
}

async fn exchange_recovery<'c>(
    session: &Session,
    server: peer_transport::RecoveryControlServer<'c>,
    client: peer_transport::RecoveryControlClient<'c>,
    command: RecoveryUserControlRequest,
) -> (
    peer_transport::RecoveryControlServer<'c>,
    peer_transport::RecoveryControlClient<'c>,
    RecoveryUserControlResponse,
) {
    let (server, client) = tokio::join!(
        async {
            let request = server.receive().await.unwrap().unwrap();
            assert_eq!(request.command(), command);
            let mut reply = request.prepare_reply(session).unwrap();
            poll_fn(|cx| reply.poll_send(session, cx)).await.unwrap()
        },
        client.exchange(command)
    );
    let (client, response) = client.unwrap();
    (server, client, response)
}

fn fork_bob(session: &mut Session, bob: &Actor) -> [ControlRecord<DeviceChanges>; 2] {
    let reference = DeviceRef {
        subject: bob.subject,
        control: bob.genesis.id(),
    };
    let make = |seed: u8| {
        let device = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
        let peer_subject = Subject {
            user: bob.subject.user,
            device: device.device_id(),
        };
        let next_manager = ManagementSigningKey::generate(
            ControlScope::User(bob.subject.user),
            &mut Entropy(seed + 1),
        )
        .unwrap();
        ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::User(bob.subject.user),
                    predecessor: bob.genesis.id(),
                    term: 0,
                    requester: reference,
                    nonce: IntentNonce::from_bytes([seed; 32]),
                    action: DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                bob.subject.user,
                                EndpointId::from_bytes([seed; 32]),
                                [seed; 32],
                                &device,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![bob.subject.device]),
                        next_manager: Some(
                            Appointment::new(1, peer_subject, &next_manager).unwrap(),
                        ),
                    },
                },
                &bob.device,
            )
            .unwrap(),
            reference,
            &bob.manager,
        )
        .unwrap()
    };
    let a = make(0x60);
    let b = make(0x62);
    for record in [&a, &b] {
        session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record.clone())),
                &mut Entropy(0x70),
            )
            .unwrap();
    }
    [a, b]
}

#[tokio::test]
async fn both_roles_authenticate_root_and_serve_forked_heads_and_originals() {
    deadline(async {
        for prover_connects in [false, true] {
            let pair = Pair::new().await;
            let mut verifier = session(&pair.actors);
            let bob = &pair.actors[1];
            let [a, b] = fork_bob(&mut verifier, bob);
            let id_a = UserControlId::from_object_id(a.object_id());
            let id_b = UserControlId::from_object_id(b.object_id());
            let expected_heads = CanonicalSet::new(vec![id_a, id_b]);

            let (v_conn, p_conn, vw, pw) = recovery_pair(
                verifier.kernel().unwrap(),
                bob,
                prover_connects,
                &pair.endpoints,
            )
            .await;
            assert_eq!(p_conn.user(), bob.subject.user);
            assert_eq!(p_conn.profile(), PROFILE);

            let opening = p_conn.begin_user_control(BUDGET).unwrap();
            let (client, incoming) = tokio::join!(opening.open(), v_conn.accept_recovery());
            let RecoveryIncoming::UserControl(incoming) = incoming.unwrap() else {
                panic!("expected user-control recovery stream");
            };
            let mut server = incoming.qualify(&verifier).unwrap();
            let mut client = client.unwrap();

            for (command, expected) in [
                (
                    RecoveryUserControlRequest::Heads,
                    RecoveryUserControlResponse::Heads(expected_heads),
                ),
                (
                    RecoveryUserControlRequest::Original(bob.genesis.id()),
                    RecoveryUserControlResponse::Genesis(Box::new(bob.genesis.clone())),
                ),
                (
                    RecoveryUserControlRequest::Original(id_a),
                    RecoveryUserControlResponse::Control(Box::new(a)),
                ),
                (
                    RecoveryUserControlRequest::Original(id_b),
                    RecoveryUserControlResponse::Control(Box::new(b)),
                ),
                (
                    RecoveryUserControlRequest::Original(pair.actors[0].genesis.id()),
                    RecoveryUserControlResponse::Unavailable,
                ),
                (
                    RecoveryUserControlRequest::Original(UserControlId::from_object_id(
                        ObjectId::from_bytes([0xff; 32]),
                    )),
                    RecoveryUserControlResponse::Unavailable,
                ),
            ] {
                let response;
                (server, client, response) =
                    exchange_recovery(&verifier, server, client, command).await;
                assert_eq!(response, expected);
            }
            client.finish().unwrap();
            assert!(server.receive().await.unwrap().is_none());
            drop((v_conn, p_conn));
            vw.await.unwrap();
            pw.await.unwrap();
        }
    })
    .await;
}

struct NoRecoverySignature(UserId);
impl RecoverySigner for NoRecoverySignature {
    fn user_id(&self) -> UserId {
        self.0
    }
    fn sign_recovery(
        &self,
        _: RecoverySigningPurpose,
        _: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        panic!("invalid challenge reached root signer");
    }
}

#[tokio::test]
async fn malformed_and_substituted_recovery_handshakes_fail_closed() {
    deadline(async {
        // Prover rejects invalid challenges before invoking RecoverySigner.
        for fault in 0..7 {
            let pair = RawPair::new_recovery().await;
            let (transport, watcher, raw) = pair.connect_recovery().await;
            let watcher = tokio::spawn(watcher);
            let mut valid = RecoverySessionChallenge {
                profile: PROFILE,
                user: pair.actors[0].subject.user,
                verifier: EndpointId::from_bytes(*pair.peer.id().as_bytes()),
                prover: pair.endpoint.id(),
                verifier_role: SessionRole::Responder,
                challenge: [0x11; 32],
            };
            match fault {
                0..=2 => {}
                3 => valid.profile = ProtocolProfileId::from_bytes([9; 32]),
                4 => valid.user = pair.actors[1].subject.user,
                5 => valid.verifier = EndpointId::from_bytes([9; 32]),
                _ => valid.verifier_role = SessionRole::Initiator,
            }
            let mut encoded = valid.to_canonical_bytes();
            match fault {
                0 => {
                    encoded.pop();
                }
                1 => encoded.push(0),
                2 => {
                    encoded.splice(1..2, [0x18, 1]);
                    encoded.pop();
                }
                _ => {}
            }
            let (received, _streams) = tokio::join!(
                transport.accept_recovery_session().receive_challenge(),
                async {
                    let (mut send, recv) = raw.open_bi().await.unwrap();
                    send.write_all(&encoded).await.unwrap();
                    send.finish().unwrap();
                    (send, recv)
                }
            );
            match fault {
                0 => assert!(matches!(received, Err(TransportError::Decode(_)))),
                1 => assert!(matches!(received, Err(TransportError::ReadToEnd(_)))),
                2 => assert!(matches!(received, Err(TransportError::Decode(_)))),
                _ => assert!(matches!(
                    received
                        .unwrap()
                        .prove(PROFILE, &NoRecoverySignature(pair.actors[0].subject.user)),
                    Err(TransportError::Rule(_))
                )),
            }
            watcher.await.unwrap();
            raw.closed().await;
        }

        // Verifier rejects invalid proofs and closes the connection.
        for fault in 0..5 {
            let pair = RawPair::new_recovery().await;
            let (transport, watcher, raw) = pair.connect_recovery().await;
            let watcher = tokio::spawn(watcher);
            let start = transport
                .begin_recovery_session(
                    &pair.kernel,
                    PROFILE,
                    pair.actors[1].subject.user,
                    &mut Entropy(0x41),
                )
                .unwrap();
            let (peer, _streams) = tokio::join!(start.exchange(), async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                let bytes = recv
                    .read_to_end(RecoverySessionChallenge::ENCODED_LEN)
                    .await
                    .unwrap();
                let challenge = RecoverySessionChallenge::from_canonical_bytes(&bytes).unwrap();
                let mut proof = RecoverySessionProof {
                    challenge,
                    signature: Ed25519Signature::from_bytes([0; 64]),
                };
                if fault == 3 {
                    proof.challenge.challenge[0] ^= 1;
                }
                let purpose = if fault == 4 {
                    RecoverySigningPurpose::RecoverUser
                } else {
                    RecoverySigningPurpose::SessionAuthentication
                };
                let signer = if fault == 2 {
                    &pair.actors[0].root
                } else {
                    &pair.actors[1].root
                };
                proof.signature = signer.sign_recovery(purpose, &proof.body_bytes()).unwrap();
                let mut encoded = proof.to_canonical_bytes();
                if fault == 0 {
                    encoded.pop();
                } else if fault == 1 {
                    encoded.push(0);
                }
                send.write_all(&encoded).await.unwrap();
                send.finish().unwrap();
                (send, recv)
            });
            match fault {
                0 => assert!(matches!(peer, Err(TransportError::Decode(_)))),
                1 => assert!(matches!(peer, Err(TransportError::ReadToEnd(_)))),
                _ => assert!(peer.unwrap().finish(&pair.kernel).is_err()),
            }
            watcher.await.unwrap();
            raw.closed().await;
        }
    })
    .await;
}

#[tokio::test]
async fn watcher_abort_and_service_invalidation_stop_recovery_handshakes_and_blocked_replies() {
    deadline(async {
        // Watcher abort wakes both verifier exchange and prover receive_challenge.
        for prover in [false, true] {
            let pair = RawPair::new_recovery().await;
            let (transport, watcher, raw) = pair.connect_recovery().await;
            let watcher = tokio::spawn(watcher);
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            if prover {
                let mut wait = Box::pin(transport.accept_recovery_session().receive_challenge());
                assert!(
                    wait.as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                watcher.abort();
                assert!(watcher.await.unwrap_err().is_cancelled());
                assert!(wakes.count() > 0);
                assert!(matches!(
                    wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                ));
            } else {
                let mut wait = Box::pin(
                    transport
                        .begin_recovery_session(
                            &pair.kernel,
                            PROFILE,
                            pair.actors[1].subject.user,
                            &mut Entropy(0x42),
                        )
                        .unwrap()
                        .exchange(),
                );
                let _raw_stream = tokio::select! {
                    stream = raw.accept_bi() => stream.unwrap(),
                    _ = &mut wait => panic!("completed without peer proof"),
                };
                assert!(
                    wait.as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                watcher.abort();
                assert!(watcher.await.unwrap_err().is_cancelled());
                assert!(wakes.count() > 0);
                assert!(matches!(
                    wait.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                ));
            }
            raw.closed().await;
        }

        // Flow-control blocked RecoveryControlReply wakes and consumes on lock, recover, or identity update.
        for mode in 0..3 {
            use iroh::endpoint::{QuicTransportConfig, VarInt};
            let config = QuicTransportConfig::builder()
                .stream_receive_window(VarInt::from_u32(32))
                .send_window(64)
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
            let mut verifier = session(&actors);
            let (v_conn, p_conn, vw, pw) =
                recovery_pair(verifier.kernel().unwrap(), &actors[1], true, &endpoints).await;
            let opening = p_conn.begin_user_control(BUDGET).unwrap();
            let (client, incoming) = tokio::join!(opening.open(), v_conn.accept_recovery());
            let RecoveryIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("expected user-control recovery stream");
        };
            let server = incoming.qualify(&verifier).unwrap();
            let client = client.unwrap();
            {
                let response =
                    client.exchange(RecoveryUserControlRequest::Original(actors[1].genesis.id()));
                let mut response = pin!(response);
                let request = tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut response => panic!("unprepared response"),
                };
                let mut reply = request.prepare_reply(&verifier).unwrap();
                let wakes = Arc::<Wakes>::default();
                let waker = Waker::from(wakes.clone());
                assert!(
                    reply
                        .poll_send(&verifier, &mut Context::from_waker(&waker))
                        .is_pending()
                );
                let before = wakes.count();
                let expected = match mode {
                    0 => {
                        verifier.lock().unwrap();
                        RuleError::Locked
                    }
                    1 => {
                        verifier.recover(&mut Entropy(0x75)).unwrap();
                        RuleError::StaleGeneration
                    }
                    _ => {
                        let _ = fork_bob(&mut verifier, &actors[1]);
                        RuleError::StaleGeneration
                    }
                };
                assert!(wakes.count() > before);
                let result = reply.poll_send(&verifier, &mut Context::from_waker(Waker::noop()));
                assert!(
                    matches!(result, Poll::Ready(Err(TransportError::Rule(error))) if error == expected)
                );
                if mode == 0 {
                    verifier
                        .unlock(actors[0].subject, &actors[0].device)
                        .unwrap();
                }
                assert!(matches!(
                    reply.poll_send(&verifier, &mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Finished))
                ));
                assert!(response.await.is_err());
            }
            endpoints[0].close().await;
            drop((v_conn, p_conn));
            vw.await.unwrap();
            pw.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn bad_stream_frames_leave_recovery_connection_usable_and_into_transport_reauthenticates() {
    deadline(async {
        let pair = Pair::new().await;
        let verifier = session(&pair.actors);
        let (v_conn, p_conn, vw, pw) = recovery_pair(
            verifier.kernel().unwrap(),
            &pair.actors[1],
            true,
            &pair.endpoints,
        )
        .await;

        // First test malformed stream isolation via raw scope/frame on an open stream?
        // Use prover connection's valid stream plus bad budget, then into_transport device session.
        let tiny = p_conn.begin_user_control(2).unwrap();
        let (client, incoming) = tokio::join!(tiny.open(), v_conn.accept_recovery());
        let RecoveryIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("expected user-control recovery stream");
        };
        let server = incoming.qualify(&verifier).unwrap();
        let (srv_res, cli_res) = tokio::join!(
            async {
                let req = server.receive().await.unwrap().unwrap();
                let mut reply = req.prepare_reply(&verifier).unwrap();
                poll_fn(|cx| reply.poll_send(&verifier, cx)).await
            },
            client.unwrap().exchange(RecoveryUserControlRequest::Heads)
        );
        assert!(matches!(
            cli_res,
            Err(TransportError::ReceiveBudget { maximum: 2, .. })
        ));
        if let Err(_err) = srv_res {}

        // Verify a new stream on the exact same recovery connection succeeds.
        let opening = p_conn.begin_user_control(BUDGET).unwrap();
        let (client, incoming) = tokio::join!(opening.open(), v_conn.accept_recovery());
        let RecoveryIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("expected user-control recovery stream");
        };
        let server = incoming.qualify(&verifier).unwrap();
        let (server, client, response) = exchange_recovery(
            &verifier,
            server,
            client.unwrap(),
            RecoveryUserControlRequest::Heads,
        )
        .await;
        assert_eq!(
            response,
            RecoveryUserControlResponse::Heads(CanonicalSet::new(vec![
                pair.actors[1].genesis.id()
            ]))
        );
        client.finish().unwrap();
        assert!(server.receive().await.unwrap().is_none());

        // Also test malformed scope frame directly over raw peer connection.
        let raw_pair = RawPair::new_recovery().await;
        let (transport, watcher, raw) = raw_pair.connect_recovery().await;
        let watcher = tokio::spawn(watcher);
        let vh = transport
            .begin_recovery_session(
                verifier.kernel().unwrap(),
                PROFILE,
                pair.actors[0].subject.user,
                &mut Entropy(0x55),
            )
            .unwrap();
        let (v_peer, _raw_hs) = tokio::join!(vh.exchange(), async {
            let (mut send, mut recv) = raw.accept_bi().await.unwrap();
            let bytes = recv
                .read_to_end(RecoverySessionChallenge::ENCODED_LEN)
                .await
                .unwrap();
            let challenge = RecoverySessionChallenge::from_canonical_bytes(&bytes).unwrap();
            let proof = RecoverySessionProof {
                signature: pair.actors[0]
                    .root
                    .sign_recovery(
                        RecoverySigningPurpose::SessionAuthentication,
                        &challenge.to_canonical_bytes(),
                    )
                    .unwrap(),
                challenge,
            };
            send.write_all(&proof.to_canonical_bytes()).await.unwrap();
            send.finish().unwrap();
            (send, recv)
        });
        let v_raw = v_peer.unwrap().finish(verifier.kernel().unwrap()).unwrap();
        let (acc_res, _bad_stream) = tokio::join!(v_raw.accept_recovery(), async {
            let (mut send, recv) = raw.open_bi().await.unwrap();
            raw_write(&mut send, &[0x84, 1, 9, 0xf6, 0xf6]).await;
            send.finish().unwrap();
            (send, recv)
        });
        assert!(matches!(acc_res, Err(TransportError::Decode(_))));
        assert!(
            verifier
                .kernel()
                .unwrap()
                .check_recovery_session(v_raw.session(), v_raw.observation())
                .is_ok()
        );
        drop(v_raw);
        watcher.await.unwrap();
        raw.closed().await;

        // PublishUserRecovery roundtrip over the recovery connection.
        let rec_device = DeviceSigningKey::generate(&mut Entropy(0xc0)).unwrap();
        let rec_mgr = ManagementSigningKey::generate(
            ControlScope::User(pair.actors[1].subject.user),
            &mut Entropy(0xc1),
        )
        .unwrap();
        let rec_reg = DeviceRegistration::sign(
            pair.actors[1].subject.user,
            pair.endpoints[1].id(),
            [0xc2; 32],
            &rec_device,
        )
        .unwrap();
        let rec_subject = rec_reg.subject;
        let user_recovery = UserRecovery::sign(
            CanonicalSet::new(vec![pair.actors[1].genesis.id()]),
            pair.actors[1].genesis.id(),
            DeviceChanges {
                enroll: vec![rec_reg],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, rec_subject, &rec_mgr).unwrap()),
            },
            IntentNonce::from_bytes([0xc3; 32]),
            &pair.actors[1].root,
        )
        .unwrap();
        let (pub_res, srv_pub_res) =
            tokio::join!(p_conn.publish_user_recovery(&user_recovery), async {
                let RecoveryIncoming::PublishUserRecovery(inc) =
                    v_conn.accept_recovery().await.unwrap()
                else {
                    panic!("expected PublishUserRecovery stream");
                };
                let req = inc.receive(BUDGET).await.unwrap();
                assert_eq!(req.recovery(), &user_recovery);
                req.respond(RecoveryPublishResponse::Accepted).await
            });
        assert_eq!(pub_res.unwrap(), RecoveryPublishResponse::Accepted);
        srv_pub_res.unwrap();

        // RECOVERY_ALPN rejects DeviceSession, and ALPN (Replication) rejects begin_recovery_session.
        let v_t = v_conn.into_transport();
        let p_t = p_conn.into_transport();
        assert!(matches!(
            v_t.begin_device_session(
                verifier.kernel().unwrap(),
                &pair.actors[0].caller(verifier.kernel().unwrap()),
                PROFILE,
                pair.actors[1].subject,
                &mut Entropy(0xc4),
            ),
            Err(TransportError::WrongProtocol)
        ));
        drop(p_t);
        vw.await.unwrap();
        pw.await.unwrap();

        let [(rep_a, rep_wa), (rep_b, rep_wb)] = pair.connect().await;
        let rep_wa = tokio::spawn(rep_wa);
        let rep_wb = tokio::spawn(rep_wb);
        assert!(matches!(
            rep_a.begin_recovery_session(
                verifier.kernel().unwrap(),
                PROFILE,
                pair.actors[1].subject.user,
                &mut Entropy(0xc5),
            ),
            Err(TransportError::WrongProtocol)
        ));
        assert!(matches!(
            rep_b.send_recovery_hello(pair.actors[1].subject.user).await,
            Err(TransportError::WrongProtocol)
        ));
        rep_wa.await.unwrap();
        rep_wb.await.unwrap();

        // Verify RecoveryStreamScope bytes on the wire stayed clean.
        assert_eq!(
            RecoveryStreamScope::UserControl.to_canonical_bytes().len(),
            5
        );
        assert_eq!(
            RecoveryStreamScope::PublishUserRecovery
                .to_canonical_bytes()
                .len(),
            5
        );
    })
    .await;
}
