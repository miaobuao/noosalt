use super::*;

#[tokio::test]
async fn incoming_lengths_truncation_schema_and_modes_fail_closed_per_stream() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut session, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let fact = file(session.kernel().unwrap(), &pair.actors[0], vec![], 1);
        session
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, session.kernel().unwrap()).await;
        let scope = ReplicaMetadataScope::Facts { target: target() };
        for fault in 0..5 {
            let (result, _streams) = tokio::join!(accept_metadata(&link), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                let mut bytes = scope.to_canonical_bytes();
                match fault {
                    0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                    1 => send.write_all(&[0; 7]).await.unwrap(),
                    2 => {
                        send.write_all(&(bytes.len() as u64).to_be_bytes())
                            .await
                            .unwrap();
                        bytes.pop();
                        send.write_all(&bytes).await.unwrap();
                    }
                    3 => {
                        bytes[1] = 2;
                        raw_write(&mut send, &bytes).await;
                    }
                    4 => {
                        bytes.push(0);
                        raw_write(&mut send, &bytes).await;
                    }
                    _ => unreachable!(),
                }
                send.finish().unwrap();
                (send, recv)
            });
            match fault {
                0 => assert!(matches!(
                    result,
                    Err(TransportError::ReceiveBudget {
                        maximum: resource_types::replication::ReplicaResourceScope::MAX_ENCODED_LEN,
                        ..
                    })
                )),
                1 => assert!(matches!(result, Err(TransportError::ReadExact(_)))),
                2 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                3 | 4 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                _ => unreachable!(),
            }
        }
        for fault in 0..4 {
            let (incoming, streams) = tokio::join!(accept_metadata(&link), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                raw_write(&mut send, &scope.to_canonical_bytes()).await;
                (send, recv)
            });
            let server = incoming.unwrap().qualify(&session, &[]).unwrap();
            let (mut send, _recv) = streams;
            let result = tokio::join!(server.receive(), async {
                match fault {
                    0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                    1 => {
                        raw_write(
                            &mut send,
                            &ReplicaMetadataRequest::Commitment.to_canonical_bytes(),
                        )
                        .await
                    }
                    2 => raw_write(&mut send, &[0x83, 1, 9, 0xf6]).await,
                    3 => {
                        send.write_all(&4_u64.to_be_bytes()).await.unwrap();
                        send.write_all(&[0x83, 1]).await.unwrap();
                    }
                    _ => unreachable!(),
                }
                send.finish().unwrap();
            })
            .0;
            match fault {
                0 => assert!(matches!(
                    result,
                    Err(TransportError::ReceiveBudget {
                        maximum: ReplicaMetadataRequest::MAX_ENCODED_LEN,
                        ..
                    })
                )),
                1 => assert!(matches!(result, Err(TransportError::WrongProtocol))),
                2 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                3 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                _ => unreachable!(),
            }
        }
        for scope in [
            ReplicaMetadataScope::Facts {
                target: ResourceRef {
                    domain: AccessDomainId::from_bytes([0xff; 32]),
                    ..target()
                },
            },
            inventory_scope(ResourceKind::Directory),
        ] {
            let (incoming, _streams) = tokio::join!(accept_metadata(&link), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                raw_write(&mut send, &scope.to_canonical_bytes()).await;
                (send, recv)
            });
            assert!(incoming.unwrap().qualify(&session, &[]).is_err());
        }
        assert!(
            session
                .kernel()
                .unwrap()
                .check_device_session(link.session(), link.observation())
                .is_ok()
        );
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn replies_obey_the_local_budget_exact_frames_and_single_flight_variant() {
    deadline(async {
        let pair = RawPair::new().await;
        let (session, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, session.kernel().unwrap()).await;
        for fault in 0..6 {
            let opening = link
                .begin_metadata(
                    session.kernel().unwrap(),
                    inventory_scope(ResourceKind::File),
                    RESPONSE_BUDGET,
                )
                .unwrap();
            let (result, _streams) = tokio::join!(
                async {
                    opening
                        .open()
                        .await
                        .unwrap()
                        .exchange(ReplicaMetadataRequest::Commitment)
                        .await
                },
                async {
                    let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                    assert_eq!(
                        raw_read(&mut recv, RESPONSE_BUDGET).await,
                        inventory_scope(ResourceKind::File).to_canonical_bytes()
                    );
                    assert_eq!(
                        raw_read(&mut recv, RESPONSE_BUDGET).await,
                        ReplicaMetadataRequest::Commitment.to_canonical_bytes()
                    );
                    match fault {
                        0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                        1 => send.write_all(&[0; 7]).await.unwrap(),
                        2 => {
                            send.write_all(&4_u64.to_be_bytes()).await.unwrap();
                            send.write_all(&[0x83, 1]).await.unwrap();
                        }
                        3 => {
                            raw_write(
                                &mut send,
                                &ReplicaMetadataResponse::Unavailable.to_canonical_bytes(),
                            )
                            .await
                        }
                        4 => raw_write(&mut send, &[0x83, 2, 3, 0xf6]).await,
                        5 => raw_write(&mut send, &[]).await,
                        _ => unreachable!(),
                    }
                    send.finish().unwrap();
                    (send, recv)
                }
            );
            match fault {
                0 => assert!(matches!(
                    result,
                    Err(TransportError::ReceiveBudget {
                        declared: u64::MAX,
                        maximum: RESPONSE_BUDGET
                    })
                )),
                1 => assert!(matches!(result, Err(TransportError::ReadExact(_)))),
                2 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                3 => assert!(matches!(result, Err(TransportError::UnexpectedReply))),
                4 | 5 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                _ => unreachable!(),
            }
        }
        assert!(
            session
                .kernel()
                .unwrap()
                .check_device_session(link.session(), link.observation())
                .is_ok()
        );
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn cancelling_partial_frames_abandons_the_stream_without_closing_the_device_link() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut session, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let fact = file(session.kernel().unwrap(), &pair.actors[0], vec![], 1);
        session
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, session.kernel().unwrap()).await;
        for header_bytes in [4, 8] {
            let opening = link
                .begin_metadata(
                    session.kernel().unwrap(),
                    inventory_scope(ResourceKind::File),
                    RESPONSE_BUDGET,
                )
                .unwrap();
            let mut exchange = Box::pin(async {
                opening
                    .open()
                    .await
                    .unwrap()
                    .exchange(ReplicaMetadataRequest::Commitment)
                    .await
            });
            let prefix = async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                let _scope = raw_read(&mut recv, RESPONSE_BUDGET).await;
                let _request = raw_read(&mut recv, RESPONSE_BUDGET).await;
                send.write_all(&1024_u64.to_be_bytes()[..header_bytes])
                    .await
                    .unwrap();
                if header_bytes == 8 {
                    send.write_all(&[0x83, 1]).await.unwrap();
                }
                (send, recv)
            };
            let (send, _recv) = tokio::select! {
                streams = prefix => streams,
                _ = &mut exchange => panic!("partial response accepted"),
            };
            assert!(
                exchange
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(exchange);
            assert!(send.stopped().await.unwrap().is_some());
        }
        let scope = ReplicaMetadataScope::Facts { target: target() };
        let encoded = scope.to_canonical_bytes();
        for header_bytes in [4, 8] {
            let (stream, (send, _recv)) = tokio::join!(link.accept_resource_stream(), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                send.write_all(&(encoded.len() as u64).to_be_bytes()[..header_bytes])
                    .await
                    .unwrap();
                if header_bytes == 8 {
                    send.write_all(&encoded[..2]).await.unwrap();
                }
                (send, recv)
            });
            let mut partial = Box::pin(stream.unwrap().receive_scope());
            assert!(
                partial
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            // A withheld selection frame owns only its own stream. A second
            // stream still uses the original qualification and fact output.
            let (server, response) = tokio::join!(
                async {
                    let server = accept_metadata(&link)
                        .await
                        .unwrap()
                        .qualify(&session, &[])
                        .unwrap();
                    let request = server.receive().await.unwrap().unwrap();
                    assert_eq!(request.command(), ReplicaMetadataRequest::Fact(fact.id()));
                    let mut reply = request.prepare_reply(&session).unwrap();
                    poll_fn(|cx| reply.poll_send(&session, cx)).await.unwrap()
                },
                async {
                    let (mut send, mut recv) = raw.open_bi().await.unwrap();
                    raw_write(&mut send, &encoded).await;
                    raw_write(
                        &mut send,
                        &ReplicaMetadataRequest::Fact(fact.id()).to_canonical_bytes(),
                    )
                    .await;
                    let response = raw_read(&mut recv, RESPONSE_BUDGET).await;
                    (send, recv, response)
                }
            );
            assert_eq!(
                ReplicaMetadataResponse::from_canonical_bytes(&response.2).unwrap(),
                ReplicaMetadataResponse::Fact(Box::new(fact.original().clone())),
            );
            drop((server, response));
            drop(partial);
            assert!(send.stopped().await.unwrap().is_some());
        }
        assert!(
            session
                .kernel()
                .unwrap()
                .check_device_session(link.session(), link.observation())
                .is_ok()
        );
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}
