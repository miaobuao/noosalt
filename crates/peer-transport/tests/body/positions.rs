use super::*;

#[tokio::test]
async fn positioned_replies_yield_between_authenticated_prefix_steps_and_fail_closed() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let body = Body::new(&[b"already retained", b"still missing"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        let key = index();
        for fault in 0..5 {
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope(fact.id(), ReplicaBodySelection::Full),
            )
            .await;
            let before = objects.reads.get();
            let mut response = Box::pin(client.at(if fault == 3 { u64::MAX } else { 1 }));
            let request = tokio::select! {
                request = server.receive() => request.unwrap().unwrap(),
                _ = &mut response => panic!("no reply has been prepared"),
            };
            let BodyPreparation::Pending(request) =
                request.prepare_reply(&sender, &objects).unwrap()
            else {
                panic!("the skipped root must yield to the host")
            };
            assert_eq!(objects.reads.get(), before + 1);
            assert!(
                response
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            match fault {
                0 => {
                    let BodyPreparation::Ready(mut reply) =
                        request.prepare_reply(&sender, &objects).unwrap()
                    else {
                        panic!("the requested ordinal is ready")
                    };
                    assert_eq!(objects.reads.get(), before + 2);
                    let (server, result) = tokio::join!(
                        poll_fn(|cx| reply.poll_send(&sender, &objects, cx)),
                        response,
                    );
                    let (client, object) = result.unwrap();
                    assert_eq!(
                        object,
                        ReplicaBodyResponse::Object(Box::new(body.ordered[1].clone()))
                    );
                    let mut backwards = Box::pin(client.at(0));
                    let request = tokio::select! {
                        request = server.unwrap().receive() => request.unwrap().unwrap(),
                        _ = &mut backwards => panic!("backward output must not be prepared"),
                    };
                    assert!(matches!(
                        request.prepare_reply(&sender, &objects),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::WrongScope
                        )))
                    ));
                    assert!(backwards.await.is_err());
                    assert_eq!(objects.reads.get(), before + 2);
                }
                1 => {
                    drop(request);
                    assert!(response.await.is_err());
                }
                2 => {
                    objects.namespace = LocalStoreId::from_bytes([0xff; 32]);
                    assert!(matches!(
                        request.prepare_reply(&sender, &objects),
                        Err(TransportError::Service(IntentError::InvalidStore))
                    ));
                    assert!(response.await.is_err());
                    objects.namespace = STORE;
                }
                3 => {
                    let mut request = request;
                    for position in 1..body.ordered.len() {
                        let BodyPreparation::Pending(next) =
                            request.prepare_reply(&sender, &objects).unwrap()
                        else {
                            panic!("a beyond-end hint must authenticate and yield each prefix")
                        };
                        request = next;
                        assert_eq!(objects.reads.get(), before + position + 1);
                    }
                    let BodyPreparation::Ready(mut reply) =
                        request.prepare_reply(&sender, &objects).unwrap()
                    else {
                        panic!("exhaustion must stop at the actual selection, not the hint")
                    };
                    let (server, result) = tokio::join!(
                        poll_fn(|cx| reply.poll_send(&sender, &objects, cx)),
                        response
                    );
                    let (client, response) = result.unwrap();
                    assert_eq!(response, ReplicaBodyResponse::Complete);
                    client.finish().unwrap();
                    assert!(server.unwrap().receive().await.unwrap().is_none());
                    assert_eq!(objects.reads.get(), before + body.ordered.len());
                }
                4 => {
                    sender.lock().unwrap();
                    assert!(matches!(
                        request.prepare_reply(&sender, &objects),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::Locked
                        )))
                    ));
                    assert!(response.await.is_err());
                    sender
                        .unlock(pair.actors[0].subject, &pair.actors[0].device)
                        .unwrap();
                }
                _ => unreachable!(),
            }
            if ![0, 3].contains(&fault) {
                assert_eq!(objects.reads.get(), before + 1);
            }
            assert_eq!(
                sender.plan_collection(&body.ids()).unwrap().objects().len(),
                body.ordered.len()
            );
        }
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
