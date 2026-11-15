use super::*;

#[tokio::test]
async fn malformed_body_headers_commands_and_qualification_fail_per_stream_without_object_io() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let mut objects = Objects::default();
        let body = Body::new(&[b"qualified"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        let key = index();
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, sender.kernel().unwrap()).await;
        let selection = scope(fact.id(), ReplicaBodySelection::Full);
        for fault in 0..5 {
            let (result, _streams) = tokio::join!(link.accept_resource(), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                let mut bytes = selection.to_canonical_bytes();
                match fault {
                    0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                    1 => send.write_all(&[0; 7]).await.unwrap(),
                    2 => {
                        bytes[1] = 2;
                        raw_write(&mut send, &bytes).await;
                    }
                    3 => {
                        bytes.push(0);
                        raw_write(&mut send, &bytes).await;
                    }
                    4 => {
                        send.write_all(&(bytes.len() as u64).to_be_bytes())
                            .await
                            .unwrap();
                        bytes.pop();
                        send.write_all(&bytes).await.unwrap();
                    }
                    _ => unreachable!(),
                }
                send.finish().unwrap();
                (send, recv)
            });
            match fault {
                0 => assert!(matches!(result, Err(TransportError::ReceiveBudget { .. }))),
                1 => assert!(matches!(result, Err(TransportError::ReadExact(_)))),
                2 | 3 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                4 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                _ => unreachable!(),
            }
        }
        for fault in 0..4 {
            let (incoming, (mut send, _recv)) = tokio::join!(accept_body(&link), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                raw_write(&mut send, &selection.to_canonical_bytes()).await;
                (send, recv)
            });
            let server = incoming
                .unwrap()
                .qualify(&mut sender, &mut objects, &key, &[])
                .unwrap();
            let (result, ()) = tokio::join!(server.receive(), async {
                match fault {
                    0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                    1 => raw_write(&mut send, &[0x82, 1, 1]).await,
                    2 => {
                        send.write_all(&3_u64.to_be_bytes()).await.unwrap();
                        send.write_all(&[0x82, 1]).await.unwrap();
                    }
                    3 => raw_write(&mut send, &[0x82, 2, 0]).await,
                    _ => unreachable!(),
                }
                send.finish().unwrap();
            });
            match fault {
                0 => assert!(matches!(result, Err(TransportError::ReceiveBudget { .. }))),
                1 | 3 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                2 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                _ => unreachable!(),
            }
        }
        let recoveries = objects.recoveries;
        for fault in 0..5 {
            let mut selection = selection.clone();
            let wrong_key = DomainIndexKey::from_bytes(DOMAIN, [0xff; 32]);
            match fault {
                0 => selection.version = FactId::from_object_id(ObjectId::from_bytes([0xff; 32])),
                1 => selection.target.resource = ResourceId::from_bytes([0xff; 32]),
                2 => selection.selection = ReplicaBodySelection::Range(0..u64::MAX),
                3 => objects.namespace = LocalStoreId::from_bytes([0xff; 32]),
                4 => {}
                _ => unreachable!(),
            }
            let (incoming, _streams) = tokio::join!(accept_body(&link), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                raw_write(&mut send, &selection.to_canonical_bytes()).await;
                (send, recv)
            });
            assert!(
                incoming
                    .unwrap()
                    .qualify(
                        &mut sender,
                        &mut objects,
                        if fault == 4 { &wrong_key } else { &key },
                        &[]
                    )
                    .is_err()
            );
            objects.namespace = STORE;
        }
        assert_eq!(objects.reads.get(), 0);
        assert_eq!(objects.recoveries, recoveries);
        assert_eq!(
            sender.plan_collection(&body.ids()).unwrap().objects().len(),
            2
        );
        assert!(
            sender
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
async fn body_response_lengths_truncation_and_schema_obey_the_local_receive_budget() {
    deadline(async {
        let pair = RawPair::new().await;
        let (session, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, session.kernel().unwrap()).await;
        let selection = scope(
            FactId::from_object_id(ObjectId::from_bytes([0x81; 32])),
            ReplicaBodySelection::Full,
        );
        for fault in 0..6 {
            let opening = link
                .begin_body(
                    session.kernel().unwrap(),
                    selection.clone(),
                    RESPONSE_BUDGET,
                )
                .unwrap();
            let (result, _streams) = tokio::join!(
                async { opening.open().await.unwrap().next().await },
                async {
                    let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                    assert_eq!(
                        raw_read(&mut recv, RESPONSE_BUDGET).await,
                        selection.to_canonical_bytes()
                    );
                    assert_eq!(raw_read(&mut recv, RESPONSE_BUDGET).await, [0x82, 1, 0]);
                    match fault {
                        0 => send.write_all(&u64::MAX.to_be_bytes()).await.unwrap(),
                        1 => send.write_all(&[0; 7]).await.unwrap(),
                        2 => {
                            send.write_all(&4_u64.to_be_bytes()).await.unwrap();
                            send.write_all(&[0x83, 1]).await.unwrap();
                        }
                        3 => raw_write(&mut send, &[0x83, 1, 2, 0xf6]).await,
                        4 => raw_write(&mut send, &[0x83, 2, 1, 0xf6]).await,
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
                        maximum: RESPONSE_BUDGET,
                        ..
                    })
                )),
                1 => assert!(matches!(result, Err(TransportError::ReadExact(_)))),
                2 => assert!(matches!(result, Err(TransportError::UnexpectedEnd))),
                3..=5 => assert!(matches!(result, Err(TransportError::Decode(_)))),
                _ => unreachable!(),
            }
        }
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}
