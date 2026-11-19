use super::*;

#[tokio::test]
async fn metadata_sources_leave_idle_receive_waits_on_their_original_qualification_only() {
    deadline(async {
        for exact in [false, true] {
            for fault in [
                OutputFault::Revoke,
                OutputFault::Lock,
                OutputFault::Recover,
                OutputFault::Conflict,
            ] {
                if exact && matches!(fault, OutputFault::Conflict) {
                    continue;
                }
                let pair = Pair::new().await;
                let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
                let (receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
                let [(a, wa), (b, wb)] = pair.connect().await;
                let wa = tokio::spawn(wa);
                let wb = tokio::spawn(wb);
                let [a, b] = authenticate(
                    [a, b],
                    &pair.actors,
                    [sender.kernel().unwrap(), receiver.kernel().unwrap()],
                )
                .await;
                let scope = if exact {
                    ReplicaMetadataScope::Facts { target: target() }
                } else {
                    inventory_scope(ResourceKind::File)
                };
                let mut receives = Vec::new();
                let mut clients = Vec::new();
                let wakes = Arc::<Wakes>::default();
                let waker = Waker::from(wakes.clone());
                for polled in [true, false] {
                    let (server, client) = open([&a, &b], &sender, &receiver, scope).await;
                    let mut receive = Box::pin(server.receive());
                    if polled {
                        assert!(
                            receive
                                .as_mut()
                                .poll(&mut Context::from_waker(&waker))
                                .is_pending()
                        );
                    }
                    receives.push(receive);
                    clients.push(client);
                }
                let before = wakes.count();
                match fault {
                    OutputFault::Revoke => change(
                        &mut sender,
                        &pair.actors[0],
                        &manager,
                        DomainChange::SetMember {
                            user: pair.actors[1].subject.user,
                            role: None,
                        },
                        vec![],
                        0x80,
                    ),
                    OutputFault::Lock => sender.lock().unwrap(),
                    OutputFault::Recover => sender.recover(&mut Entropy(0x81)).unwrap(),
                    OutputFault::Conflict => {
                        // Both inventory sources were empty; their first binding
                        // matters even while neither peer has sent a command.
                        let root = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
                        sender
                            .retain_history_candidate(root.original(), &mut Entropy(0x82))
                            .unwrap();
                    }
                    OutputFault::CloseObservation | OutputFault::SealedConflict => unreachable!(),
                }
                assert!(
                    wakes.count() > before,
                    "idle metadata source was not woken: exact={exact}, {fault:?}"
                );
                let state = (
                    sender.kernel().unwrap().control_checkpoint(),
                    sender.kernel().unwrap().retained_fact_count(),
                );
                for mut receive in receives {
                    assert!(matches!(
                        receive
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop())),
                        Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                    ));
                }
                assert_eq!(
                    (
                        sender.kernel().unwrap().control_checkpoint(),
                        sender.kernel().unwrap().retained_fact_count()
                    ),
                    state
                );
                receiver
                    .kernel()
                    .unwrap()
                    .check_device_session(b.session(), b.observation())
                    .unwrap();
                drop(clients);
                drop((a, b));
                wa.await.unwrap();
                wb.await.unwrap();
            }
        }
    })
    .await;
}
