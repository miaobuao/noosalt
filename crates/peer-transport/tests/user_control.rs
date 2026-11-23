#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use peer_transport::{
    DeviceConnection, ReplicaIncoming, TransportError, UserControlClient, UserControlServer,
};
use peer_workflows::ResourceSession;
use protocol_types::codec::WireValue;
use protocol_types::replication::{ReplicaStreamScope, ReplicaUserControlRequest};
use protocol_types::{ObjectId, UserControlId};
use replica_kernel::replication::ReplicaUserControlResponse;
use replica_kernel::{ControlTransition, RuleError};

#[path = "support/resources.rs"]
mod resources;
mod support;
use resources::*;
use support::*;

#[path = "user_control/convergence.rs"]
mod convergence;
#[path = "user_control/domain_control.rs"]
mod domain_control;
#[path = "user_control/domain_control_fetch.rs"]
mod domain_control_fetch;
#[path = "user_control/domain_seal.rs"]
mod domain_seal;
#[path = "user_control/domain_user_control.rs"]
mod domain_user_control;
#[path = "user_control/fetch.rs"]
mod fetch;
#[path = "user_control/key_shard.rs"]
mod key_shard;
#[path = "user_control/recovery.rs"]
mod recovery;

const BUDGET: usize = 64 * 1024;

fn session(actors: &[Actor; 2]) -> Session {
    let mut session = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0xf0),
    )
    .unwrap();
    for actor in actors {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0xf1),
            )
            .unwrap();
    }
    session
}

async fn open<'c>(
    server_link: &'c DeviceConnection,
    client_link: &'c DeviceConnection,
    server: &Session,
    client: &Session,
) -> (UserControlServer<'c>, UserControlClient<'c>) {
    let opening = client_link
        .begin_user_control(client.kernel().unwrap(), BUDGET)
        .unwrap();
    let (client, incoming) = tokio::join!(opening.open(), server_link.accept_replica());
    let ReplicaIncoming::UserControl(incoming) = incoming.unwrap() else {
        panic!("wrong stream kind")
    };
    (incoming.qualify(server).unwrap(), client.unwrap())
}

async fn exchange<'c>(
    session: &Session,
    server: UserControlServer<'c>,
    client: UserControlClient<'c>,
    command: ReplicaUserControlRequest,
) -> (
    UserControlServer<'c>,
    UserControlClient<'c>,
    ReplicaUserControlResponse,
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

#[tokio::test]
async fn both_directions_disclose_only_the_requesters_own_controls_without_a_domain() {
    deadline(async {
        let pair = Pair::new().await;
        let sessions = [session(&pair.actors), session(&pair.actors)];
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let links = authenticate(
            [a, b],
            &pair.actors,
            [sessions[0].kernel().unwrap(), sessions[1].kernel().unwrap()],
        )
        .await;
        for client_index in 0..2 {
            let server_index = 1 - client_index;
            let (mut server, mut client) = open(
                &links[server_index],
                &links[client_index],
                &sessions[server_index],
                &sessions[client_index],
            )
            .await;
            let own = &pair.actors[client_index];
            for (command, expected) in [
                (
                    ReplicaUserControlRequest::Head,
                    ReplicaUserControlResponse::Head(own.genesis.id()),
                ),
                (
                    ReplicaUserControlRequest::Original(own.genesis.id()),
                    ReplicaUserControlResponse::Genesis(Box::new(own.genesis.clone())),
                ),
                (
                    ReplicaUserControlRequest::Original(pair.actors[server_index].genesis.id()),
                    ReplicaUserControlResponse::Unavailable,
                ),
                (
                    ReplicaUserControlRequest::Original(UserControlId::from_object_id(
                        ObjectId::from_bytes([0xff; 32]),
                    )),
                    ReplicaUserControlResponse::Unavailable,
                ),
            ] {
                let response;
                (server, client, response) =
                    exchange(&sessions[server_index], server, client, command).await;
                assert_eq!(response, expected);
            }
            client.finish().unwrap();
            assert!(server.receive().await.unwrap().is_none());
        }
        drop(links);
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn prepared_replies_are_consumed_when_service_qualification_ends() {
    deadline(async {
        for (recover, blocked) in [(false, false), (true, false), (false, true), (true, true)] {
            use iroh::endpoint::{QuicTransportConfig, VarInt};
            let config = QuicTransportConfig::builder()
                .stream_receive_window(VarInt::from_u32(32))
                .send_window(64)
                .build();
            let endpoints = [
                peer_transport::TransportEndpoint::bind(builder().transport_config(config.clone())).await.unwrap(),
                peer_transport::TransportEndpoint::bind(builder().transport_config(config)).await.unwrap(),
            ];
            let actors = [Actor::new(10, endpoints[0].id()), Actor::new(30, endpoints[1].id())];
            let kernels = [kernel(&[&actors[0], &actors[1]], 0x70), kernel(&[&actors[0], &actors[1]], 0x80)];
            let pair = Pair { endpoints, actors, kernels };
            let mut sender = session(&pair.actors);
            let receiver = session(&pair.actors);
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = authenticate([a, b], &pair.actors, [sender.kernel().unwrap(), receiver.kernel().unwrap()]).await;
            let (server, client) = open(&a, &b, &sender, &receiver).await;
            let response = client.exchange(ReplicaUserControlRequest::Original(pair.actors[1].genesis.id()));
            let mut response = pin!(response);
            let request = tokio::select! {
                request = server.receive() => request.unwrap().unwrap(),
                _ = &mut response => panic!("unprepared response"),
            };
            let mut reply = request.prepare_reply(&sender).unwrap();
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            if blocked {
                // The client sent its command but is not polling the response.
                assert!(reply.poll_send(&sender, &mut Context::from_waker(&waker)).is_pending());
            }
            let before = wakes.count();
            let expected = if recover {
                sender.recover(&mut Entropy(0x75)).unwrap();
                RuleError::StaleGeneration
            } else {
                sender.lock().unwrap();
                RuleError::Locked
            };
            if blocked {
                assert!(wakes.count() > before, "device invalidation must wake blocked control output");
            }
            let result = reply.poll_send(&sender, &mut Context::from_waker(Waker::noop()));
            assert!(matches!(&result, Poll::Ready(Err(TransportError::Rule(error))) if *error == expected), "recover={recover}, blocked={blocked}: {:?}", result.map(|value| value.err()));
            if !recover {
                sender.unlock(pair.actors[0].subject, &pair.actors[0].device).unwrap();
            }
            assert!(matches!(reply.poll_send(&sender, &mut Context::from_waker(Waker::noop())), Poll::Ready(Err(TransportError::Finished))));
            assert!(response.await.is_err());
            pair.endpoints[0].close().await;
            wa.await.unwrap();
            wb.await.unwrap();
        }
    }).await;
}

#[tokio::test]
async fn waiting_for_a_reply_wakes_on_lock_and_cannot_resume_after_unlock() {
    deadline(async {
        let pair = Pair::new().await;
        let sender = session(&pair.actors);
        let mut receiver = session(&pair.actors);
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let (server, client) = open(&a, &b, &sender, &receiver).await;
        let mut response = pin!(client.exchange(ReplicaUserControlRequest::Head));
        let request = tokio::select! {
            request = server.receive() => request.unwrap().unwrap(),
            _ = &mut response => panic!("unprepared response"),
        };
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(
            response
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let before = wakes.count();
        receiver.lock().unwrap();
        assert!(wakes.count() > before);
        receiver
            .unlock(pair.actors[1].subject, &pair.actors[1].device)
            .unwrap();
        assert!(matches!(
            response
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
        drop(request);
        pair.endpoints[0].close().await;
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn substituted_originals_and_malformed_frames_fail_only_the_current_stream() {
    deadline(async {
        let pair = RawPair::new().await;
        let session = session(&pair.actors);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, session.kernel().unwrap()).await;
        for fault in 0..4 {
            let (incoming, streams) = tokio::join!(link.accept_replica(), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                raw_write(
                    &mut send,
                    &ReplicaStreamScope::UserControl.to_canonical_bytes(),
                )
                .await;
                (send, recv)
            });
            let ReplicaIncoming::UserControl(incoming) = incoming.unwrap() else {
                panic!("wrong stream kind")
            };
            let server = incoming.qualify(&session).unwrap();
            let (mut send, _recv) = streams;
            let (result, ()) = tokio::join!(server.receive(), async {
                match fault {
                    0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                    1 => raw_write(&mut send, &[0x83, 2, 0, 0xf6]).await,
                    2 => {
                        send.write_all(&4_u64.to_be_bytes()).await.unwrap();
                        send.write_all(&[0x83, 1]).await.unwrap();
                    }
                    3 => raw_write(&mut send, &[0x83, 1, 0, 0xf6, 0]).await,
                    _ => unreachable!(),
                }
                send.finish().unwrap();
            });
            match fault {
                0 => assert!(matches!(
                    result,
                    Err(TransportError::ReceiveBudget {
                        maximum: ReplicaUserControlRequest::MAX_ENCODED_LEN,
                        ..
                    })
                )),
                1 | 3 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                2 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                _ => unreachable!(),
            }
        }
        for fault in 0..6 {
            let opening = link
                .begin_user_control(session.kernel().unwrap(), BUDGET)
                .unwrap();
            let command = ReplicaUserControlRequest::Original(pair.actors[0].genesis.id());
            let (result, _streams) = tokio::join!(
                async { opening.open().await.unwrap().exchange(command).await },
                async {
                    let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                    assert_eq!(
                        raw_read(&mut recv, BUDGET).await,
                        ReplicaStreamScope::UserControl.to_canonical_bytes()
                    );
                    assert_eq!(
                        raw_read(&mut recv, BUDGET).await,
                        command.to_canonical_bytes()
                    );
                    match fault {
                        0 => {
                            raw_write(
                                &mut send,
                                &ReplicaUserControlResponse::Genesis(Box::new(
                                    pair.actors[1].genesis.clone(),
                                ))
                                .to_canonical_bytes(),
                            )
                            .await
                        }
                        1 => {
                            raw_write(
                                &mut send,
                                &ReplicaUserControlResponse::Head(pair.actors[0].genesis.id())
                                    .to_canonical_bytes(),
                            )
                            .await
                        }
                        2 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                        3 => raw_write(&mut send, &[0x83, 2, 4, 0xf6]).await,
                        4 => {
                            send.write_all(&4_u64.to_be_bytes()).await.unwrap();
                            send.write_all(&[0x83, 1]).await.unwrap();
                        }
                        5 => {
                            raw_write(
                                &mut send,
                                &ReplicaUserControlResponse::Unavailable.to_canonical_bytes(),
                            )
                            .await
                        }
                        _ => unreachable!(),
                    }
                    send.finish().unwrap();
                    (send, recv)
                }
            );
            match fault {
                0 | 1 => assert!(matches!(result, Err(TransportError::UnexpectedReply))),
                2 => assert!(matches!(
                    result,
                    Err(TransportError::ReceiveBudget {
                        maximum: BUDGET,
                        ..
                    })
                )),
                3 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                4 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                5 => {
                    let (client, response) = result.unwrap();
                    assert_eq!(response, ReplicaUserControlResponse::Unavailable);
                    client.finish().unwrap();
                }
                _ => unreachable!(),
            }
        }
        session
            .kernel()
            .unwrap()
            .check_device_session(link.session(), link.observation())
            .unwrap();
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_received_control_uses_the_original_transaction_and_ends_the_old_local_session() {
    use peer_workflows::ReplicaUserControlInput;
    use protocol_crypto::DeviceSigningKey;
    use protocol_types::control::ControlScope;
    use protocol_types::{CanonicalSet, DeviceRef, EndpointId, IntentNonce};
    use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
    use replica_kernel::{ControlRecord, Request, SignedRequest};

    deadline(async {
        let pair = Pair::new().await;
        let mut sender = session(&pair.actors);
        let mut receiver = session(&pair.actors);
        let bob = &pair.actors[1];
        let reference = DeviceRef {
            subject: bob.subject,
            control: bob.genesis.id(),
        };
        let device = DeviceSigningKey::generate(&mut Entropy(0x60)).unwrap();
        let record = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::User(bob.subject.user),
                    predecessor: bob.genesis.id(),
                    term: 0,
                    requester: reference,
                    nonce: IntentNonce::from_bytes([0x61; 32]),
                    action: DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                bob.subject.user,
                                EndpointId::from_bytes([0x62; 32]),
                                [0x63; 32],
                                &device,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                },
                &bob.device,
            )
            .unwrap(),
            reference,
            &bob.manager,
        )
        .unwrap();
        let id = UserControlId::from_object_id(record.object_id());
        sender
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record)),
                &mut Entropy(0x70),
            )
            .unwrap();
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let (server, client) = open(&a, &b, &sender, &receiver).await;
        let (server, client, response) =
            exchange(&sender, server, client, ReplicaUserControlRequest::Head).await;
        assert_eq!(response, ReplicaUserControlResponse::Head(id));
        let (server, client, response) = exchange(
            &sender,
            server,
            client,
            ReplicaUserControlRequest::Original(id),
        )
        .await;
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .current_control(),
            Ok(bob.genesis.id())
        );
        assert_eq!(
            receiver.receive_replica_user_control(
                b.session(),
                b.observation(),
                id,
                response,
                &mut Entropy(0x71)
            ),
            Ok(ReplicaUserControlInput::Retained)
        );
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .current_control(),
            Ok(id)
        );
        assert!(matches!(
            b.begin_user_control(receiver.kernel().unwrap(), BUDGET),
            Err(TransportError::Rule(RuleError::StaleGeneration))
        ));
        client.finish().unwrap();
        assert!(server.receive().await.unwrap().is_none());
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
