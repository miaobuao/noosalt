use std::sync::Arc;

use super::*;

#[derive(Clone, Copy, Debug)]
enum Change {
    Control,
    Binding,
    Lock,
}

fn assert_stale<T>(attempt: impl Future<Output = Result<T, TransportError>>, change: Change) {
    let mut attempt = std::pin::pin!(attempt);
    assert!(
        matches!(
            attempt
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
        ),
        "old attempt survived: {change:?}"
    );
}

#[tokio::test]
async fn qualification_invalidation_ends_network_and_shared_body_attempts_and_releases_their_leases()
 {
    deadline(async {
        for change in [Change::Control, Change::Binding, Change::Lock] {
            let pair = Pair::new().await;
            let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (mut receiver, manager) = setup(TestRepository::default(), &pair.actors, 1, true);
            let mut objects = Objects::default();
            let mut received = Objects::default();
            let body = Body::new(&[b"a stale qualification must release an incomplete root"]);
            body.cache(&mut sender, &mut objects);
            let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
            receiver
                .retain_history_candidate(fact.original(), &mut Entropy(0x75))
                .unwrap();
            let root = &body.ordered[0];
            receiver
                .cache_object(&mut received, root, &mut Entropy(0x76))
                .unwrap();
            let root_ids = CanonicalSet::new(vec![root.id()]);
            let handle = local(&receiver, &pair.actors[1]);
            let scope = scope(fact.id(), ReplicaBodySelection::Full);
            let ids = [FETCH, FileFetchId::from_bytes([0x92; 32])];
            for id in ids {
                request(&mut receiver, &handle, id, &scope);
            }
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
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope.clone(),
            )
            .await;
            let mut leader = client
                .begin_file_fetch(&mut receiver, &mut received, &handle, ids[0], &key, &[])
                .unwrap();
            assert_eq!(
                leader
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Retained(root.id())
            );
            assert_eq!(
                leader
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::NeedsNetwork
            );
            let mut exchange = Box::pin(leader.exchange());
            let unanswered = tokio::select! {
                request = server.receive() => request.unwrap().unwrap(),
                _ = &mut exchange => panic!("source has not replied"),
            };
            assert!(
                exchange
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope.clone(),
            )
            .await;
            let mut waiter = client
                .begin_file_fetch(&mut receiver, &mut received, &handle, ids[1], &key, &[])
                .unwrap();
            assert_eq!(
                waiter
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Retained(root.id())
            );
            assert_eq!(
                waiter
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::WaitingForShared
            );
            let mut wait = Box::pin(waiter.wait_for_shared());
            assert!(
                wait.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(server);
            let (server, client) =
                open([&a, &b], &mut sender, &mut objects, &receiver, &key, scope).await;
            let mut ordinary = client
                .begin_fetch(&mut receiver, &mut received, &key, &[])
                .unwrap();
            assert_eq!(
                ordinary
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::Retained(root.id())
            );
            assert_eq!(
                ordinary
                    .advance(&mut receiver, &mut received, &mut NoEntropy)
                    .unwrap(),
                BodyFetchProgress::WaitingForShared
            );
            // This ordinary attempt is invalidated before its first wait poll.
            let unpolled = ordinary.wait_for_shared();
            drop(server);
            assert!(matches!(
                receiver.plan_collection(&root_ids),
                Err(IntentError::Retention(
                    resource_core::retention::RetentionError::IncompleteClosure(_)
                ))
            ));
            let before = wakes.count();
            match change {
                Change::Control => resources::change(
                    &mut receiver,
                    &pair.actors[0],
                    &manager,
                    resource_core::authority::DomainChange::SetMember {
                        user: pair.actors[1].subject.user,
                        role: Some(resource_core::authority::Role::Editor),
                    },
                    vec![fact.id()],
                    0xb0,
                ),
                Change::Binding => {
                    let competing = file(receiver.kernel().unwrap(), &pair.actors[0], vec![], 0xb1);
                    receiver
                        .retain_history_candidate(competing.original(), &mut Entropy(0xb2))
                        .unwrap();
                }
                Change::Lock => receiver.lock().unwrap(),
            }
            assert!(
                wakes.count() > before,
                "qualification did not wake attempts: {change:?}"
            );
            let io = (
                received.recoveries,
                received.reads.get(),
                received.bytes.len(),
            );
            assert_stale(exchange, change);
            assert_stale(wait, change);
            assert_stale(unpolled, change);
            assert_eq!(
                (
                    received.recoveries,
                    received.reads.get(),
                    received.bytes.len()
                ),
                io
            );
            if matches!(change, Change::Lock) {
                receiver
                    .unlock(pair.actors[1].subject, &pair.actors[1].device)
                    .unwrap();
            }
            let handle = local(&receiver, &pair.actors[1]);
            for id in ids {
                assert_eq!(
                    receiver.file_fetch_status(&handle, id).unwrap().phase,
                    FileFetchPhase::Pending
                );
            }
            assert_eq!(
                receiver.plan_collection(&root_ids).unwrap().objects().len(),
                1
            );
            sender
                .kernel()
                .unwrap()
                .check_device_session(a.session(), a.observation())
                .unwrap();
            drop(unanswered);
            drop((a, b));
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
