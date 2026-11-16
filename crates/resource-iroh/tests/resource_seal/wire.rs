use super::*;

#[tokio::test]
async fn reply_budget_resource_schema_and_suffix_are_checked_without_acceptance() {
    deadline(async {
        let pair = RawPair::new().await;
        let (session, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, session.kernel().unwrap()).await;
        let scope = ReplicaResourceSealScope {
            target: target(),
            control: head(&session),
        };
        for fault in 0..6 {
            let opening = link
                .begin_resource_seal(
                    session.kernel().unwrap(),
                    scope,
                    if fault == 0 { 1 } else { RESPONSE_BUDGET },
                )
                .unwrap();
            let (client, (mut send, mut recv)) =
                tokio::join!(opening.open(), async { raw.accept_bi().await.unwrap() });
            let request = raw_read(&mut recv, ReplicaStreamScope::MAX_ENCODED_LEN).await;
            assert_eq!(
                ReplicaResourceSealScope::from_canonical_bytes(&request).unwrap(),
                scope
            );
            assert_eq!(recv.read_chunk(1).await.unwrap(), None);
            let mut proof = HistorySealIndex::empty(DOMAIN).prove(RESOURCE);
            if fault == 1 {
                proof.resource = ResourceId::from_bytes([0xee; 32]);
            }
            let mut bytes = proof.to_canonical_bytes();
            if fault == 2 {
                bytes[1] = 2;
            }
            let (result, ()) = tokio::join!(client.unwrap().receive(), async {
                if fault == 3 {
                    send.write_all(&(bytes.len() as u64).to_be_bytes())
                        .await
                        .unwrap();
                    send.write_all(&bytes[..bytes.len() - 1]).await.unwrap();
                } else {
                    raw_write(&mut send, &bytes).await;
                    if fault == 4 {
                        raw_write(&mut send, &[]).await;
                    }
                }
                send.finish().unwrap();
            });
            if fault == 5 {
                // Syntax and correlation succeed for a forged but well-formed
                // claim. Only the existing signed-root verifier authenticates it.
                let forged = result.unwrap();
                let signed = HistorySealIndex::new(
                    DOMAIN,
                    std::collections::BTreeMap::from([(
                        RESOURCE,
                        CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes(
                            [0x55; 32],
                        ))]),
                    )]),
                )
                .unwrap();
                assert!(forged.verify(DOMAIN, signed.commitment()).is_err());
            } else {
                assert!(result.is_err(), "fault {fault}");
            }
        }
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
        pair.endpoint.close().await;
        watcher.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn extra_request_payload_and_cancelled_receive_do_not_poison_other_streams() {
    deadline(async {
        let pair = RawPair::new().await;
        let (session, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(transport, &raw, &pair.actors, session.kernel().unwrap()).await;
        let scope = ReplicaResourceSealScope {
            target: target(),
            control: head(&session),
        };
        for mode in 0..3 {
            let (incoming, (mut send, mut recv)) = tokio::join!(link.accept_replica(), async {
                let (mut send, recv) = raw.open_bi().await.unwrap();
                raw_write(&mut send, &scope.to_canonical_bytes()).await;
                (send, recv)
            });
            let ReplicaIncoming::ResourceSeal(incoming) = incoming.unwrap() else {
                panic!("wrong stream");
            };
            match mode {
                0 => {
                    raw_write(&mut send, &[]).await;
                    send.finish().unwrap();
                    assert!(matches!(
                        incoming.receive().await,
                        Err(TransportError::WrongProtocol)
                    ));
                }
                1 => {
                    let mut receiving = Box::pin(incoming.receive());
                    assert!(
                        receiving
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                    drop(receiving);
                    assert!(send.stopped().await.unwrap().is_some());
                }
                _ => {
                    send.finish().unwrap();
                    let mut reply = incoming
                        .receive()
                        .await
                        .unwrap()
                        .prepare_reply(&session, &[])
                        .unwrap();
                    let (sent, bytes) = tokio::join!(
                        poll_fn(|cx| reply.poll_send(&session, cx)),
                        raw_read(&mut recv, RESPONSE_BUDGET)
                    );
                    sent.unwrap();
                    let proof =
                        resource_types::seal::ResourceSealProof::from_canonical_bytes(&bytes)
                            .unwrap();
                    assert!(proof.facts.as_slice().is_empty());
                    assert_eq!(recv.read_chunk(1).await.unwrap(), None);
                }
            }
        }
        session
            .kernel()
            .unwrap()
            .check_device_session(link.session(), link.observation())
            .unwrap();
        pair.endpoint.close().await;
        watcher.await.unwrap();
    })
    .await;
}
