use std::cell::RefCell;
use std::sync::Arc;

use resource_core::authority::DomainChange;
use resource_iroh::TransportEndpoint;

use super::*;

#[path = "output/invalidated.rs"]
mod invalidated;

#[derive(Clone, Copy, Debug)]
enum Fault {
    Revoke,
    Lock,
    Recover,
    Close,
    Conflict,
    Namespace,
}

async fn output_boundary(fault: Fault, blocked: bool) {
    use iroh::endpoint::{QuicTransportConfig, VarInt};
    let config = QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(1024))
        .send_window(4096)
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
    let (mut sender, manager) = setup(TestRepository::default(), &actors, 0, true);
    let (receiver, _) = setup(TestRepository::default(), &actors, 1, true);
    let mut objects = Objects::default();
    let body = Body::new(&[&vec![0x71; 64 * 1024]]);
    body.cache(&mut sender, &mut objects);
    let fact = body.retain(&mut sender, &actors[0], vec![]);
    let (a, b) = tokio::join!(
        endpoints[0].connect(endpoints[1].addr()),
        endpoints[1].accept()
    );
    let (a, wa) = a.unwrap();
    let (b, wb) = b.unwrap().unwrap();
    let wa = tokio::spawn(wa);
    let wb = tokio::spawn(wb);
    let [a, b] = authenticate(
        [a, b],
        &actors,
        [sender.kernel().unwrap(), receiver.kernel().unwrap()],
    )
    .await;
    let key = index();
    let (server, client) = open(
        [&a, &b],
        &mut sender,
        &mut objects,
        &receiver,
        &key,
        scope(fact.id(), ReplicaBodySelection::Full),
    )
    .await;
    let (server, client, root) = next(&sender, &objects, server, client).await;
    assert_eq!(
        root,
        ReplicaBodyResponse::Object(Box::new(body.ordered[0].clone()))
    );
    let response = client.next();
    let mut response = pin!(response);
    let request = tokio::select! { request = server.receive() => request.unwrap().unwrap(), _ = &mut response => panic!("reply before preparation") };
    let sender = RefCell::new(sender);
    let mut reply = request.prepare_reply(&sender.borrow(), &objects).unwrap();
    let reads = objects.reads.get();
    assert_eq!(reads, 2);
    let wakes = Arc::<Wakes>::default();
    let waker = Waker::from(wakes.clone());
    if blocked {
        assert!(
            reply
                .poll_send(&sender.borrow(), &objects, &mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    let before = wakes.count();
    // No session borrow survives either preparation or the actual Pending poll.
    match fault {
        Fault::Revoke => change(
            &mut sender.borrow_mut(),
            &actors[0],
            &manager,
            DomainChange::SetMember {
                user: actors[1].subject.user,
                role: None,
            },
            vec![],
            0x80,
        ),
        Fault::Lock => sender.borrow_mut().lock().unwrap(),
        Fault::Recover => sender.borrow_mut().recover(&mut Entropy(0x81)).unwrap(),
        Fault::Close => drop(a.observation().close_on_drop()),
        Fault::Conflict => {
            let conflict = Body::new(&[b"competing genesis"]).retain(
                &mut sender.borrow_mut(),
                &actors[0],
                vec![],
            );
            assert_ne!(conflict.id(), fact.id());
        }
        Fault::Namespace => objects.namespace = LocalStoreId::from_bytes([0xff; 32]),
    }
    if blocked && !matches!(fault, Fault::Namespace) {
        assert!(
            wakes.count() > before,
            "qualification did not wake the blocked body output: {fault:?}"
        );
    }
    let error = match reply.poll_send(
        &sender.borrow(),
        &objects,
        &mut Context::from_waker(Waker::noop()),
    ) {
        Poll::Ready(Err(error)) => error,
        _ => panic!("old output continued: {fault:?}, blocked={blocked}"),
    };
    match fault {
        Fault::Namespace => assert!(matches!(
            error,
            TransportError::Service(IntentError::InvalidStore)
        )),
        Fault::Lock => assert!(matches!(
            error,
            TransportError::Service(IntentError::Rule(RuleError::Locked))
        )),
        _ => assert!(matches!(
            error,
            TransportError::Service(IntentError::Rule(RuleError::StaleGeneration))
        )),
    }
    assert_eq!(
        objects.reads.get(),
        reads,
        "write qualification performed object IO"
    );
    assert!(matches!(
        reply.poll_send(
            &sender.borrow(),
            &objects,
            &mut Context::from_waker(Waker::noop())
        ),
        Poll::Ready(Err(TransportError::Finished))
    ));
    assert!(
        response.await.is_err(),
        "abandoned partial object became a complete reply"
    );
    endpoints[0].close().await;
    wa.await.unwrap();
    wb.await.unwrap();
}

#[tokio::test]
async fn prepared_and_real_flow_control_blocked_body_replies_recheck_original_qualification() {
    deadline(async {
        for fault in [
            Fault::Revoke,
            Fault::Lock,
            Fault::Recover,
            Fault::Close,
            Fault::Conflict,
            Fault::Namespace,
        ] {
            for blocked in [false, true] {
                output_boundary(fault, blocked).await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn cancellation_of_each_stream_owner_reclaims_only_its_runtime_lease() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let body = Body::new(&[b"cancelled ciphertext"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa); let wb = tokio::spawn(wb);
        let [a, b] = authenticate([a, b], &pair.actors, [sender.kernel().unwrap(), receiver.kernel().unwrap()]).await;
        let key = index();
        let selection = scope(fact.id(), ReplicaBodySelection::Full);
        drop(b.begin_body(receiver.kernel().unwrap(), selection.clone(), RESPONSE_BUDGET).unwrap().open());
        drop(a.accept_resource());
        for operation in 0..4 {
            let (server, client) = open([&a, &b], &mut sender, &mut objects, &receiver, &key, selection.clone()).await;
            if operation == 0 {
                let mut receive = Box::pin(server.receive());
                assert!(receive.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
                drop(receive);
                assert!(client.next().await.is_err());
            } else {
                let mut response = Box::pin(client.next());
                let request = tokio::select! { request = server.receive() => request.unwrap().unwrap(), _ = &mut response => panic!("unexpected reply") };
                if operation == 1 {
                    drop(request);
                    assert!(response.await.is_err());
                } else if operation == 2 {
                    drop(request.prepare_reply(&sender, &objects).unwrap());
                    assert!(response.await.is_err());
                } else {
                    drop(response);
                    drop(request);
                }
            }
            assert_eq!(sender.retention().unwrap().evaluate(&body.ids()).unwrap().objects().len(), 0);
            let before = objects.reads.get();
            assert_eq!(sender.plan_collection(&body.ids()).unwrap().objects().len(), 2);
            assert_eq!(objects.reads.get(), before);
        }
        // Empty selections have neither object IO nor lease, but Complete must
        // still pass the original qualification immediately before writing.
        {
        let (server, client) = open([&a, &b], &mut sender, &mut objects, &receiver, &key, scope(fact.id(), ReplicaBodySelection::Range(0..0))).await;
        let response = client.next(); let mut response = pin!(response);
        let request = tokio::select! { request = server.receive() => request.unwrap().unwrap(), _ = &mut response => panic!("unexpected reply") };
        let reads = objects.reads.get();
        let mut reply = request.prepare_reply(&sender, &objects).unwrap();
        sender.lock().unwrap();
        assert!(matches!(reply.poll_send(&sender, &objects, &mut Context::from_waker(Waker::noop())), Poll::Ready(Err(TransportError::Service(IntentError::Rule(RuleError::Locked))))));
        assert_eq!(objects.reads.get(), reads);
        assert!(response.await.is_err());
        }
        drop((a, b)); wa.await.unwrap(); wb.await.unwrap();
    }).await;
}

#[tokio::test]
async fn decoded_ciphertext_cannot_revive_a_locked_receivers_original_body_intake() {
    use resource_service::ReplicaBodyFetchStep;

    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"late ciphertext"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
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
        let key = index();
        let kernel = receiver.kernel().unwrap();
        let intake = kernel
            .open_replica_intake(b.session(), b.observation(), target())
            .unwrap();
        let intake = kernel
            .open_replica_file_intake(intake, b.observation(), fact.id(), &[])
            .unwrap();
        let mut round = receiver
            .begin_replica_body(
                &mut received,
                intake,
                b.observation(),
                &key,
                ReplicaBodySelection::Full,
            )
            .unwrap();
        assert_eq!(
            receiver
                .advance_replica_body(&mut received, b.observation(), &mut round, &mut NoEntropy)
                .unwrap(),
            ReplicaBodyFetchStep::Fetch(body.ordered[0].id())
        );
        let (server, client) = open(
            [&a, &b],
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            scope(fact.id(), ReplicaBodySelection::Full),
        )
        .await;
        let (server, client, response) = next(&sender, &objects, server, client).await;
        let ReplicaBodyResponse::Object(object) = response else {
            panic!("not a ciphertext object")
        };
        receiver.lock().unwrap();
        assert_eq!(
            receiver.supply_replica_body(b.observation(), &mut round, object.id(), *object.clone()),
            Err(IntentError::Rule(RuleError::Locked))
        );
        receiver
            .unlock(pair.actors[1].subject, &pair.actors[1].device)
            .unwrap();
        assert_eq!(
            receiver.supply_replica_body(b.observation(), &mut round, object.id(), *object),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert!(received.bytes.is_empty());
        assert_eq!(received.reads.get(), 0);
        drop((server, client, round));
        assert_eq!(
            sender.plan_collection(&body.ids()).unwrap().objects().len(),
            2
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
