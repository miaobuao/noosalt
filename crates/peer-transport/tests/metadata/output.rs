use std::sync::Arc;

use super::*;

#[path = "output/invalidated.rs"]
mod invalidated;

#[derive(Clone, Copy, Debug)]
enum OutputFault {
    Revoke,
    Lock,
    Recover,
    CloseObservation,
    Conflict,
    SealedConflict,
}

async fn assert_output_boundary(exact: bool, fault: OutputFault, block_first: bool) {
    use iroh::endpoint::{QuicTransportConfig, VarInt};
    use replica_kernel::files::{DirectoryChange, ResourceMetadata};

    let config = QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(1024))
        .send_window(4096)
        .build();
    let endpoints = [
        peer_transport::TransportEndpoint::bind(builder().transport_config(config.clone()))
            .await
            .unwrap(),
        peer_transport::TransportEndpoint::bind(builder().transport_config(config))
            .await
            .unwrap(),
    ];
    let actors = [
        Actor::new(10, endpoints[0].id()),
        Actor::new(30, endpoints[1].id()),
    ];
    let (mut sender, manager) = setup(TestRepository::default(), &actors, 0, true);
    let (receiver, _) = setup(TestRepository::default(), &actors, 1, true);
    let original = large_directory(&mut sender, &actors[0]);
    if matches!(fault, OutputFault::SealedConflict) {
        let mut sealed = original.body().parents.as_slice().to_vec();
        sealed.push(original.id());
        change(
            &mut sender,
            &actors[0],
            &manager,
            DomainChange::Seal,
            sealed,
            0x74,
        );
    }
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
    let sender = RefCell::new(sender);
    let scope = if exact {
        ReplicaMetadataScope::Facts { target: target() }
    } else {
        inventory_scope(ResourceKind::Directory)
    };
    let opening = b
        .begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
        .unwrap();
    let (client, incoming) = tokio::join!(opening.open(), accept_metadata(&a));
    let server = incoming.unwrap().qualify(&sender.borrow(), &[]).unwrap();
    let response = client
        .unwrap()
        .exchange(ReplicaMetadataRequest::Fact(original.id()));
    let mut response = pin!(response);
    let request = tokio::select! {
        request = server.receive() => request.unwrap().unwrap(),
        _ = &mut response => panic!("reply arrived before its preparation"),
    };
    let mut reply = request.prepare_reply(&sender.borrow()).unwrap();
    let mut sending = Box::pin(poll_fn(|cx| reply.poll_send(&sender.borrow(), cx)));
    let wakes = Arc::<Wakes>::default();
    let waker = Waker::from(wakes.clone());
    if block_first {
        // The peer has sent its request but is not polling its
        // receiver. A payload larger than both windows must
        // stop in real QUIC flow control, without timing sleeps.
        assert!(
            sending
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
    }
    let before = wakes.count();
    // A suspended network operation holds no Ref/Kernel borrow.
    {
        let mut sender = sender.borrow_mut();
        match fault {
            OutputFault::Revoke => change(
                &mut sender,
                &actors[0],
                &manager,
                DomainChange::SetMember {
                    user: actors[1].subject.user,
                    role: None,
                },
                vec![],
                0x75,
            ),
            OutputFault::Lock => sender.lock().unwrap(),
            OutputFault::Recover => sender.recover(&mut Entropy(0x76)).unwrap(),
            OutputFault::CloseObservation => drop(a.observation().close_on_drop()),
            OutputFault::Conflict | OutputFault::SealedConflict => {
                let conflict = seal(
                    sender.kernel().unwrap(),
                    &actors[0],
                    vec![],
                    ResourceMetadata::Directory(DirectoryChange::Initialize {
                        write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
                    }),
                    0x77,
                );
                sender
                    .retain_history_candidate(conflict.original(), &mut Entropy(0x78))
                    .unwrap();
                if exact && matches!(fault, OutputFault::SealedConflict) {
                    let view = sender
                        .kernel()
                        .unwrap()
                        .open_replica_view(a.session(), a.observation(), target(), &[])
                        .unwrap();
                    assert!(
                        sender
                            .kernel()
                            .unwrap()
                            .replica_fact(&view, a.observation(), original.id())
                            .is_ok()
                    );
                }
            }
        }
    }
    if block_first {
        assert!(
            wakes.count() > before,
            "qualification did not wake the blocked metadata output: {fault:?}, exact={exact}"
        );
    }
    let error = match sending
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(Err(error)) => error,
        _ => panic!("old output continued: {fault:?}, exact={exact}, blocked={block_first}"),
    };
    let expected = match fault {
        OutputFault::Lock => RuleError::Locked,
        OutputFault::Conflict if exact => RuleError::NotAuthorized,
        _ => RuleError::StaleGeneration,
    };
    assert!(
        matches!(error, TransportError::Service(IntentError::Rule(error)) if error == expected)
    );
    drop(sending);
    if matches!(fault, OutputFault::Lock) {
        sender
            .borrow_mut()
            .unlock(actors[0].subject, &actors[0].device)
            .unwrap();
    }
    assert!(matches!(
        reply.poll_send(&sender.borrow(), &mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(TransportError::Finished))
    ));
    assert!(
        response.await.is_err(),
        "partial old payload became a complete response"
    );
    endpoints[0].close().await;
    wa.await.unwrap();
    wb.await.unwrap();
}

#[tokio::test]
async fn prepared_and_flow_control_blocked_replies_recheck_original_qualifications() {
    deadline(async {
        for exact in [false, true] {
            for fault in [
                OutputFault::Revoke,
                OutputFault::Lock,
                OutputFault::Recover,
                OutputFault::CloseObservation,
                OutputFault::Conflict,
                OutputFault::SealedConflict,
            ] {
                for block_first in [false, true] {
                    assert_output_boundary(exact, fault, block_first).await;
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_delayed_decoded_reply_cannot_revive_a_locked_receivers_old_intake() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let fact = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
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
        let (server, client) = open(
            [&a, &b],
            &sender,
            &receiver,
            ReplicaMetadataScope::Facts { target: target() },
        )
        .await;
        let intake = receiver
            .kernel()
            .unwrap()
            .open_replica_intake(b.session(), b.observation(), target())
            .unwrap();
        let mut round = receiver
            .begin_replica_metadata(intake, b.observation(), &CanonicalSet::new(vec![fact.id()]))
            .unwrap();
        assert_eq!(
            receiver
                .advance_replica_metadata(&mut round, b.observation(), &mut NoEntropy)
                .unwrap(),
            ReplicaMetadataStep::Fetch(fact.id())
        );
        let response = client.exchange(ReplicaMetadataRequest::Fact(fact.id()));
        let mut response = pin!(response);
        let request = tokio::select! {
            request = server.receive() => request.unwrap().unwrap(),
            _ = &mut response => panic!("unexpected early response"),
        };
        let mut reply = request.prepare_reply(&sender).unwrap();
        let (_server, response) =
            tokio::join!(poll_fn(|cx| reply.poll_send(&sender, cx)), response);
        let (_client, ReplicaMetadataResponse::Fact(original)) = response.unwrap() else {
            panic!("not an original")
        };
        // The host may already hold decoded bytes when its qualification ends.
        receiver.lock().unwrap();
        assert_eq!(
            receiver.supply_replica_metadata(
                &mut round,
                b.observation(),
                fact.id(),
                &original,
                &mut NoEntropy
            ),
            Err(IntentError::Rule(RuleError::Locked))
        );
        receiver
            .unlock(pair.actors[1].subject, &pair.actors[1].device)
            .unwrap();
        assert_eq!(
            receiver.supply_replica_metadata(
                &mut round,
                b.observation(),
                fact.id(),
                &original,
                &mut NoEntropy
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        drop((_server, _client));
        pair.endpoints[0].close().await;
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
