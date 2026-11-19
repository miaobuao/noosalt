use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use iroh::endpoint::{QuicTransportConfig, VarInt};
use peer_transport::{
    DeviceConnection, DomainControlClient, DomainControlServer, ReplicaIncoming, TransportEndpoint,
    TransportError,
};
use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{DomainIndexKey, ManagementSigningKey};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::replication::{ReplicaDomainControlRequest, ReplicaStreamScope};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{AccessDomainId, CanonicalSet, DomainControlId, IntentNonce, ObjectId};
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::replication::ReplicaDomainControlResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{
    Appointment, ControlRecord, ControlStatus, ControlTransition, Request, RuleError, SignedRequest,
};

use super::*;

async fn open_domain<'c>(
    server_link: &'c DeviceConnection,
    client_link: &'c DeviceConnection,
    server: &Session,
    client: &Session,
    domain: AccessDomainId,
) -> (DomainControlServer<'c>, DomainControlClient<'c>) {
    let opening = client_link
        .begin_domain_control(client.kernel().unwrap(), domain, BUDGET)
        .unwrap();
    let (client, incoming) = tokio::join!(opening.open(), server_link.accept_replica());
    let ReplicaIncoming::DomainControl(incoming) = incoming.unwrap() else {
        panic!("wrong stream kind")
    };
    assert_eq!(incoming.domain(), domain);
    (incoming.qualify(server).unwrap(), client.unwrap())
}

async fn exchange_domain<'c, R: Repository>(
    session: &ResourceSession<R>,
    server: DomainControlServer<'c>,
    client: DomainControlClient<'c>,
    command: ReplicaDomainControlRequest,
) -> (
    DomainControlServer<'c>,
    DomainControlClient<'c>,
    ReplicaDomainControlResponse,
) {
    let (server, client) = tokio::join!(
        async {
            let request = server.receive().await.unwrap().unwrap();
            assert_eq!(request.domain(), DOMAIN);
            assert_eq!(request.command(), command);
            let mut reply = request.prepare_reply(session).unwrap();
            poll_fn(|cx| reply.poll_send(session, cx)).await.unwrap()
        },
        client.exchange(command)
    );
    let (client, response) = client.unwrap();
    (server, client, response)
}

fn observe_domain_proposal(
    session: &mut Session,
    owner: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    nonce: u8,
) -> (DomainControlId, HistorySealIndex) {
    let kernel = session.kernel().unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    let evidence = kernel
        .history_seal_index(DOMAIN, &CanonicalSet::new(vec![]))
        .unwrap();
    let record = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: authority.current_control().unwrap(),
                term: authority.manager().unwrap().term,
                requester: reference(kernel, owner),
                nonce: IntentNonce::from_bytes([nonce; 32]),
                action: DomainProposal {
                    change,
                    seal: evidence.commitment(),
                },
            },
            &owner.device,
        )
        .unwrap(),
        reference(kernel, owner),
        manager,
    )
    .unwrap();
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(nonce),
        )
        .unwrap();
    (id, evidence)
}

#[tokio::test]
async fn admitted_peer_without_local_domain_fetches_genesis_and_settled_controls_over_udp() {
    deadline(async {
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        // Bob holds identities only — zero local DomainGenesis yet.
        let receiver = session(&pair.actors);
        assert!(receiver.kernel().unwrap().authority(DOMAIN).is_err());

        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;

        let (mut server, mut client) = open_domain(&a, &b, &sender, &receiver, DOMAIN).await;
        assert_eq!(client.domain(), DOMAIN);
        assert_eq!(server.domain(), DOMAIN);

        let expected_head = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        let response;
        (server, client, response) =
            exchange_domain(&sender, server, client, ReplicaDomainControlRequest::Head).await;
        assert_eq!(response, ReplicaDomainControlResponse::Head(expected_head));

        // Walk back the complete settled chain from Head down to DomainGenesis over UDP.
        let mut chain = Vec::new();
        let mut cursor = Some(expected_head);
        while let Some(id) = cursor {
            let reply;
            (server, client, reply) = exchange_domain(
                &sender,
                server,
                client,
                ReplicaDomainControlRequest::Original(id),
            )
            .await;
            cursor = match &reply {
                ReplicaDomainControlResponse::Control(record) => {
                    assert_eq!(DomainControlId::from_object_id(record.object_id()), id);
                    chain.push(id);
                    Some(record.request.body.predecessor)
                }
                ReplicaDomainControlResponse::Genesis(genesis) => {
                    assert_eq!(genesis.domain, DOMAIN);
                    assert_eq!(genesis.id(), id);
                    chain.push(id);
                    None
                }
                other => panic!("unexpected original response: {other:?}"),
            };
        }
        assert_eq!(chain.len(), 3);

        // Unknown original and cross-domain ID return Unavailable cleanly.
        let missing = DomainControlId::from_object_id(ObjectId::from_bytes([0xde; 32]));
        let unrelated_domain_genesis = DomainGenesis::sign(
            AccessDomainId::from_bytes([0x99; 32]),
            reference(sender.kernel().unwrap(), &pair.actors[0]),
            Appointment::new(
                0,
                pair.actors[0].subject,
                &ManagementSigningKey::generate(
                    ControlScope::Domain(AccessDomainId::from_bytes([0x99; 32])),
                    &mut Entropy(0x41),
                )
                .unwrap(),
            )
            .unwrap(),
            reference(sender.kernel().unwrap(), &pair.actors[0]),
            DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0x99; 32]), [0x42; 32])
                .commitment(),
            IntentNonce::from_bytes([0x43; 32]),
            &pair.actors[0].device,
        )
        .unwrap()
        .id();
        for query in [missing, unrelated_domain_genesis] {
            let reply;
            (server, client, reply) = exchange_domain(
                &sender,
                server,
                client,
                ReplicaDomainControlRequest::Original(query),
            )
            .await;
            assert_eq!(reply, ReplicaDomainControlResponse::Unavailable);
        }
        client.finish().unwrap();
        assert!(server.receive().await.unwrap().is_none());

        // Qualifying an unknown domain fails closed at qualify without taking down the connection.
        let unknown_domain = AccessDomainId::from_bytes([0xbb; 32]);
        let bad_open = b
            .begin_domain_control(receiver.kernel().unwrap(), unknown_domain, BUDGET)
            .unwrap();
        let (bad_client, bad_incoming) = tokio::join!(bad_open.open(), a.accept_replica());
        let ReplicaIncoming::DomainControl(bad_incoming) = bad_incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        assert_eq!(bad_incoming.domain(), unknown_domain);
        assert!(matches!(
            bad_incoming.qualify(&sender),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::NotAuthorized
            )))
        ));
        assert!(
            bad_client
                .unwrap()
                .exchange(ReplicaDomainControlRequest::Head)
                .await
                .is_err()
        );

        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn waiting_seal_serves_established_reader_and_denies_pending_or_removed_members_over_udp() {
    deadline(async {
        let pair = Pair::new().await;
        // Start with only Alice admitted (admit_peers = false).
        let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, false);
        let receiver = session(&pair.actors);

        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;

        // Propose adding Bob without finish_domain (WaitingSeal, pending un-admitted Bob): qualify must deny Bob.
        let (add_bob_id, add_bob_seal) = observe_domain_proposal(
            &mut sender,
            &pair.actors[0],
            &manager,
            DomainChange::SetMember {
                user: pair.actors[1].subject.user,
                role: Some(Role::Viewer),
            },
            0x62,
        );
        assert_eq!(
            sender.kernel().unwrap().authority(DOMAIN).unwrap().status(),
            ControlStatus::WaitingSeal
        );
        let opening = b
            .begin_domain_control(receiver.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap();
        let (cli, inc) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::DomainControl(inc) = inc.unwrap() else {
            panic!("wrong stream kind")
        };
        assert!(matches!(
            inc.qualify(&sender),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::NotAuthorized
            )))
        ));
        assert!(
            cli.unwrap()
                .exchange(ReplicaDomainControlRequest::Head)
                .await
                .is_err()
        );

        // Seal Bob's admission: now Bob is an established admitted reader.
        sender
            .finish_domain(DOMAIN, add_bob_id, &add_bob_seal, &mut Entropy(0x63))
            .unwrap();
        // Propose an unsealed RotateSecret so status is WaitingSeal with Bob ALREADY admitted.
        let next_dist = sender
            .kernel()
            .unwrap()
            .prepare_key_distribution(
                &pair.actors[0].caller(sender.kernel().unwrap()),
                DOMAIN,
                PROFILE,
                IntentNonce::from_bytes([0x64; 32]),
                &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                &mut Entropy(0x64),
            )
            .unwrap()
            .distribution()
            .clone();
        let (waiting_rot_id, waiting_rot_seal) = observe_domain_proposal(
            &mut sender,
            &pair.actors[0],
            &manager,
            DomainChange::RotateSecret {
                distribution: Box::new(next_dist),
            },
            0x65,
        );
        let (mut server, mut client) = open_domain(&a, &b, &sender, &receiver, DOMAIN).await;
        let head_resp;
        (server, client, head_resp) =
            exchange_domain(&sender, server, client, ReplicaDomainControlRequest::Head).await;
        assert_eq!(
            head_resp,
            ReplicaDomainControlResponse::Head(waiting_rot_id)
        );
        let rot_resp;
        (server, client, rot_resp) = exchange_domain(
            &sender,
            server,
            client,
            ReplicaDomainControlRequest::Original(waiting_rot_id),
        )
        .await;
        assert!(matches!(rot_resp, ReplicaDomainControlResponse::Control(_)));
        client.finish().unwrap();
        assert!(server.receive().await.unwrap().is_none());

        // Finish RotateSecret, then observe unsealed SetMember(None) removing Bob -> immediate denial before finish_domain.
        sender
            .finish_domain(
                DOMAIN,
                waiting_rot_id,
                &waiting_rot_seal,
                &mut Entropy(0x66),
            )
            .unwrap();
        let _ = observe_domain_proposal(
            &mut sender,
            &pair.actors[0],
            &manager,
            DomainChange::SetMember {
                user: pair.actors[1].subject.user,
                role: None,
            },
            0x67,
        );
        let opening2 = b
            .begin_domain_control(receiver.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap();
        let (cli2, inc2) = tokio::join!(opening2.open(), a.accept_replica());
        let ReplicaIncoming::DomainControl(inc2) = inc2.unwrap() else {
            panic!("wrong stream kind")
        };
        assert!(matches!(
            inc2.qualify(&sender),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::NotAuthorized
            )))
        ));
        assert!(
            cli2.unwrap()
                .exchange(ReplicaDomainControlRequest::Head)
                .await
                .is_err()
        );

        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn backpressure_invalidation_and_malformed_domain_control_frames_fail_only_the_current_stream()
 {
    deadline(async {
        for cause in 0..3 {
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
            let kernels = [
                kernel(&[&actors[0], &actors[1]], 0x70),
                kernel(&[&actors[0], &actors[1]], 0x80),
            ];
            let pair = Pair {
                endpoints,
                actors,
                kernels,
            };
            let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
            let receiver = session(&pair.actors);
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = authenticate(
                [a, b],
                &pair.actors,
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;

            let (server, client) = open_domain(&a, &b, &sender, &receiver, DOMAIN).await;
            let control_id = sender
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap();
            let mut response =
                pin!(client.exchange(ReplicaDomainControlRequest::Original(control_id)));
            let request = tokio::select! {
                request = server.receive() => request.unwrap().unwrap(),
                _ = &mut response => panic!("unprepared response"),
            };
            let mut reply = request.prepare_reply(&sender).unwrap();
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            assert!(
                reply
                    .poll_send(&sender, &mut Context::from_waker(&waker))
                    .is_pending()
            );
            let before = wakes.count();
            let expected = match cause {
                0 => {
                    sender.lock().unwrap();
                    RuleError::Locked
                }
                1 => {
                    sender.recover(&mut Entropy(0x75)).unwrap();
                    RuleError::StaleGeneration
                }
                2 => {
                    let _ = observe_domain_proposal(
                        &mut sender,
                        &pair.actors[0],
                        &manager,
                        DomainChange::SetMember {
                            user: pair.actors[1].subject.user,
                            role: None,
                        },
                        0x76,
                    );
                    RuleError::StaleGeneration
                }
                _ => unreachable!(),
            };
            assert!(
                wakes.count() > before,
                "view invalidation must wake blocked domain control output (cause={cause})"
            );
            let result = reply.poll_send(&sender, &mut Context::from_waker(Waker::noop()));
            assert!(
                matches!(&result, Poll::Ready(Err(TransportError::Rule(err))) if *err == expected),
                "cause={cause}: got {:?}",
                result.map(|s| s.err())
            );
            assert!(matches!(
                reply.poll_send(&sender, &mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(TransportError::Finished))
            ));
            assert!(response.await.is_err());
            pair.endpoints[0].close().await;
            pair.endpoints[1].close().await;
            wa.await.unwrap();
            wb.await.unwrap();
        }

        // Raw malformed request/response/scope frames fail only the current stream while leaving the session open.
        let raw_pair = RawPair::new().await;
        let (raw_session, _) = setup(TestRepository::default(), &raw_pair.actors, 0, true);
        let (transport, watcher, raw) = raw_pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(
            transport,
            &raw,
            &raw_pair.actors,
            raw_session.kernel().unwrap(),
        )
        .await;

        // Invalid scope frame (tag 4 with null domain).
        let (acc_res, _bad_scope) = tokio::join!(link.accept_replica(), async {
            let (mut send, recv) = raw.open_bi().await.unwrap();
            raw_write(&mut send, &[0x84, 1, 4, 0xf6, 0xf6]).await;
            send.finish().unwrap();
            (send, recv)
        });
        assert!(matches!(acc_res, Err(TransportError::Decode(_))));

        // Invalid incoming requests on a qualified DomainControlServer.
        for fault in 0..3 {
            let (incoming, streams) = tokio::join!(link.accept_replica(), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                raw_write(
                    &mut send,
                    &ReplicaStreamScope::DomainControl(DOMAIN).to_canonical_bytes(),
                )
                .await;
                (send, recv)
            });
            let ReplicaIncoming::DomainControl(incoming) = incoming.unwrap() else {
                panic!("wrong stream kind")
            };
            let server = incoming.qualify(&raw_session).unwrap();
            let (mut send, _recv) = streams;
            let (result, ()) = tokio::join!(server.receive(), async {
                match fault {
                    0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                    1 => raw_write(&mut send, &[0x83, 1, 2, 0xf6]).await,
                    2 => {
                        send.write_all(&4_u64.to_be_bytes()).await.unwrap();
                        send.write_all(&[0x83, 1]).await.unwrap();
                    }
                    _ => unreachable!(),
                }
                send.finish().unwrap();
            });
            match fault {
                0 => assert!(matches!(
                    result,
                    Err(TransportError::ReceiveBudget {
                        maximum: ReplicaDomainControlRequest::MAX_ENCODED_LEN,
                        ..
                    })
                )),
                1 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                2 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                _ => unreachable!(),
            }
        }

        // Substituted wrong-domain / Unavailable-on-Head / wrong-original replies fail client exchange.
        let other_domain = AccessDomainId::from_bytes([0xbb; 32]);
        let other_genesis = DomainGenesis::sign(
            other_domain,
            reference(raw_session.kernel().unwrap(), &raw_pair.actors[0]),
            Appointment::new(
                0,
                raw_pair.actors[0].subject,
                &ManagementSigningKey::generate(
                    ControlScope::Domain(other_domain),
                    &mut Entropy(0x41),
                )
                .unwrap(),
            )
            .unwrap(),
            reference(raw_session.kernel().unwrap(), &raw_pair.actors[0]),
            DomainIndexKey::from_bytes(other_domain, [0x42; 32]).commitment(),
            IntentNonce::from_bytes([0x43; 32]),
            &raw_pair.actors[0].device,
        )
        .unwrap();
        let settled_head = raw_session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        for fault in 0..4 {
            let opening = link
                .begin_domain_control(raw_session.kernel().unwrap(), DOMAIN, BUDGET)
                .unwrap();
            let command = if fault == 0 {
                ReplicaDomainControlRequest::Head
            } else {
                ReplicaDomainControlRequest::Original(settled_head)
            };
            let (result, _srv) = tokio::join!(
                async { opening.open().await.unwrap().exchange(command).await },
                async {
                    let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                    assert_eq!(
                        raw_read(&mut recv, BUDGET).await,
                        ReplicaStreamScope::DomainControl(DOMAIN).to_canonical_bytes()
                    );
                    assert_eq!(
                        raw_read(&mut recv, BUDGET).await,
                        command.to_canonical_bytes()
                    );
                    match fault {
                        0 => {
                            // Unavailable for Head is forbidden.
                            raw_write(
                                &mut send,
                                &ReplicaDomainControlResponse::Unavailable.to_canonical_bytes(),
                            )
                            .await;
                        }
                        1 => {
                            // Cross-domain genesis fails matches_request.
                            raw_write(
                                &mut send,
                                &ReplicaDomainControlResponse::Genesis(Box::new(
                                    other_genesis.clone(),
                                ))
                                .to_canonical_bytes(),
                            )
                            .await;
                        }
                        2 => {
                            // Corrupted CBOR frame fails decode.
                            raw_write(&mut send, &[0x83, 1, 5, 0xf6]).await;
                        }
                        3 => {
                            // Legitimate Unavailable for Original succeeds.
                            raw_write(
                                &mut send,
                                &ReplicaDomainControlResponse::Unavailable.to_canonical_bytes(),
                            )
                            .await;
                        }
                        _ => unreachable!(),
                    }
                    send.finish().unwrap();
                    (send, recv)
                }
            );
            match fault {
                0 | 1 => assert!(matches!(result, Err(TransportError::UnexpectedReply))),
                2 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                3 => {
                    let (client, resp) = result.unwrap();
                    assert_eq!(resp, ReplicaDomainControlResponse::Unavailable);
                    client.finish().unwrap();
                }
                _ => unreachable!(),
            }
        }
        // DeviceSession stayed healthy throughout malformed streams.
        raw_session
            .kernel()
            .unwrap()
            .check_device_session(link.session(), link.observation())
            .unwrap();
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}
