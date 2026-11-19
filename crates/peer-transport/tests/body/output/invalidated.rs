use super::*;

#[tokio::test]
async fn stale_body_sources_end_before_or_after_first_receive_poll_without_peer_progress() {
    deadline(async {
        for fault in [Fault::Revoke, Fault::Lock, Fault::Recover, Fault::Conflict] {
            let pair = Pair::new().await;
            let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
            let mut objects = Objects::default();
            let body = Body::new(&[b"an idle peer must not keep a stale source lease"]);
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
            let selection = scope(fact.id(), ReplicaBodySelection::Full);
            let mut receives = Vec::new();
            let mut clients = Vec::new();
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            for polled in [true, false] {
                let (server, client) = open(
                    [&a, &b],
                    &mut sender,
                    &mut objects,
                    &receiver,
                    &key,
                    selection.clone(),
                )
                .await;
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
            // An ordinary new version cannot retarget or cancel either source.
            body.retain(&mut sender, &pair.actors[0], vec![fact.id()]);
            assert!(
                receives[0]
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let before = wakes.count();
            match fault {
                Fault::Revoke => change(
                    &mut sender,
                    &pair.actors[0],
                    &manager,
                    DomainChange::SetMember {
                        user: pair.actors[1].subject.user,
                        role: None,
                    },
                    vec![],
                    0x81,
                ),
                Fault::Lock => sender.lock().unwrap(),
                Fault::Recover => sender.recover(&mut Entropy(0x82)).unwrap(),
                Fault::Conflict => {
                    Body::new(&[b"competing genesis"]).retain(&mut sender, &pair.actors[0], vec![]);
                }
                _ => unreachable!(),
            }
            assert!(
                wakes.count() > before,
                "idle source was not woken: {fault:?}"
            );
            let io = (objects.recoveries, objects.reads.get(), objects.bytes.len());
            for mut receive in receives {
                assert!(matches!(
                    receive
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration))),
                ));
            }
            assert_eq!(
                (objects.recoveries, objects.reads.get(), objects.bytes.len()),
                io
            );
            assert_eq!(objects.reads.get(), 0);
            if matches!(fault, Fault::Lock) {
                sender
                    .unlock(pair.actors[0].subject, &pair.actors[0].device)
                    .unwrap();
            }
            assert_eq!(
                sender.plan_collection(&body.ids()).unwrap().objects().len(),
                2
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
    })
    .await;
}
