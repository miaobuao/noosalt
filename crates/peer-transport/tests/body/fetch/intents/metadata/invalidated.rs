use std::sync::Arc;

use protocol_crypto::DeviceSigningKey;
use protocol_types::control::ControlScope;
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::{ControlRecord, ControlTransition, Request, SignedRequest};

use super::*;

#[derive(Clone, Copy, Debug)]
enum Change {
    Control,
    Participant,
    Lock,
    LockBeforePoll,
    Recovery,
    Unrelated,
    Version,
}

fn enroll(sender: &mut Session, receiver: &mut Session, actor: &Actor) {
    let kernel = receiver.kernel().unwrap();
    let key = DeviceSigningKey::generate(&mut Entropy(0xc0)).unwrap();
    let registration = DeviceRegistration::sign(
        actor.subject.user,
        actor.genesis.device.endpoint,
        actor.receiving.public_key(),
        &key,
    )
    .unwrap();
    let record = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(actor.subject.user),
                predecessor: kernel
                    .identity(actor.subject.user)
                    .unwrap()
                    .current_control()
                    .unwrap(),
                term: 0,
                requester: reference(kernel, actor),
                nonce: IntentNonce::from_bytes([0xc1; 32]),
                action: DeviceChanges {
                    enroll: vec![registration],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
            },
            &actor.device,
        )
        .unwrap(),
        reference(kernel, actor),
        &actor.manager,
    )
    .unwrap();
    for session in [sender, receiver] {
        session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record.clone())),
                &mut Entropy(0xc2),
            )
            .unwrap();
    }
}

#[tokio::test]
async fn original_metadata_qualification_wakes_network_waits_without_ending_the_durable_wish() {
    deadline(async {
        for change in [
            Change::Control,
            Change::Participant,
            Change::Lock,
            Change::LockBeforePoll,
            Change::Recovery,
            Change::Unrelated,
            Change::Version,
        ] {
            let pair = Pair::new().await;
            let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (mut receiver, manager) = setup(TestRepository::default(), &pair.actors, 1, true);
            let fact = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                .unwrap();
            let handle = local(&receiver, &pair.actors[1]);
            request(
                &mut receiver,
                &handle,
                FETCH,
                &scope(fact.id(), ReplicaBodySelection::Full),
            );
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = authenticate(
                [a, b],
                &pair.actors,
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;
            let (server, client) = open_metadata([&a, &b], &sender, &receiver).await;
            let mut fetch = client.begin_file_fetch(&receiver, &handle, FETCH).unwrap();
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(fact.id()))
            );
            // A paused file attempt must observe the same intake boundary as
            // the unanswered network round, without waiting for its timer.
            let key = index();
            let delayed = b
                .begin_file_fetch(&receiver, &handle, FETCH, &key, RESPONSE_BUDGET)
                .unwrap();
            let (delayed, delayed_incoming) = tokio::join!(delayed.exchange(), a.accept_replica());
            let mut delayed = delayed.unwrap();
            let delayed_incoming = delayed_incoming.unwrap();
            assert_eq!(
                delayed
                    .advance(&mut receiver, &mut Objects::default(), &[], &mut NoEntropy)
                    .unwrap(),
                FileFetchProgress::Progressed
            );
            let (timer, wake) = tokio::sync::oneshot::channel::<()>();
            let mut delays = FileFetchWaits::new();
            delays.resume_after(delayed, async move {
                wake.await.unwrap();
            });
            let mut exchange = Box::pin(fetch.exchange());
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            let delay_wakes = Arc::<Wakes>::default();
            let delay_waker = Waker::from(delay_wakes.clone());
            if !matches!(change, Change::LockBeforePoll) {
                assert!(
                    pin!(delays.next())
                        .as_mut()
                        .poll(&mut Context::from_waker(&delay_waker))
                        .is_pending()
                );
            }
            let (unanswered, idle) = if matches!(change, Change::LockBeforePoll) {
                (None, Some(server))
            } else {
                let request = tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut exchange => panic!("source has not replied"),
                };
                assert!(
                    exchange
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                (Some(request), None)
            };
            let before = wakes.count();
            let delay_before = delay_wakes.count();
            match change {
                Change::Control => resources::change(
                    &mut receiver,
                    &pair.actors[0],
                    &manager,
                    replica_kernel::authority::DomainChange::SetMember {
                        user: pair.actors[1].subject.user,
                        role: Some(replica_kernel::authority::Role::Editor),
                    },
                    vec![],
                    0xb0,
                ),
                Change::Participant => enroll(&mut sender, &mut receiver, &pair.actors[1]),
                Change::Lock | Change::LockBeforePoll => receiver.lock().unwrap(),
                Change::Recovery => receiver.recover(&mut Entropy(0xb1)).unwrap(),
                Change::Unrelated => {
                    let carol = Actor::new(50, pair.endpoints[0].id());
                    receiver
                        .apply_control(
                            ControlTransition::InitializeUser {
                                genesis: Box::new(carol.genesis.clone()),
                                expected_user: carol.subject.user,
                                expected_profile: IDENTITY_PROFILE,
                            },
                            &mut Entropy(0xb2),
                        )
                        .unwrap();
                }
                Change::Version => {
                    receiver
                        .retain_history_candidate(fact.original(), &mut Entropy(0xb3))
                        .unwrap();
                }
            }
            let stale = !matches!(change, Change::Unrelated | Change::Version);
            let state = (
                receiver.kernel().unwrap().control_checkpoint(),
                receiver.kernel().unwrap().retained_fact_count(),
            );
            if stale {
                if !matches!(change, Change::LockBeforePoll) {
                    assert!(
                        delay_wakes.count() > delay_before,
                        "lost delay qualification wake: {change:?}"
                    );
                }
                assert!(matches!(
                    delays.next().await.unwrap().into_result(),
                    Err(TransportError::Rule(RuleError::StaleGeneration))
                ));
                assert!(timer.is_closed());
            } else {
                assert!(
                    pin!(delays.next())
                        .as_mut()
                        .poll(&mut Context::from_waker(&delay_waker))
                        .is_pending()
                );
                timer.send(()).unwrap();
                drop(delays.next().await.unwrap().into_result().unwrap());
            }
            assert!(delays.is_empty());
            drop((delays, delayed_incoming));
            if stale {
                if !matches!(change, Change::LockBeforePoll) {
                    assert!(
                        wakes.count() > before,
                        "lost qualification wake: {change:?}"
                    );
                }
                assert!(
                    matches!(
                        exchange
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop())),
                        Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
                    ),
                    "old network wait survived: {change:?}"
                );
                drop(exchange);
                assert_eq!(
                    (
                        receiver.kernel().unwrap().control_checkpoint(),
                        receiver.kernel().unwrap().retained_fact_count()
                    ),
                    state,
                );
                drop((unanswered, idle));
                if matches!(change, Change::Lock | Change::LockBeforePoll) {
                    receiver
                        .unlock(pair.actors[1].subject, &pair.actors[1].device)
                        .unwrap();
                }
                // New credentials, not resumption of the old half-frame.
                let [a, b] = authenticate(
                    [a.into_transport(), b.into_transport()],
                    &pair.actors,
                    [sender.kernel().unwrap(), receiver.kernel().unwrap()],
                )
                .await;
                let handle = local(&receiver, &pair.actors[1]);
                assert_eq!(
                    receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                    FileFetchPhase::Pending
                );
                let (server, client) = open_metadata([&a, &b], &sender, &receiver).await;
                let fetch = client.begin_file_fetch(&receiver, &handle, FETCH).unwrap();
                let ((), requested) = tokio::join!(
                    serve_metadata(server, &sender),
                    drive_metadata(fetch, &mut receiver, &handle),
                );
                assert_eq!(requested, vec![fact.id()]);
                drop((a, b));
            } else {
                assert!(
                    exchange
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                let mut reply = unanswered.unwrap().prepare_reply(&sender).unwrap();
                let (server, fetch) =
                    tokio::join!(poll_fn(|cx| reply.poll_send(&sender, cx)), exchange,);
                let ((), requested) = tokio::join!(
                    serve_metadata(server.unwrap(), &sender),
                    drive_metadata(fetch.unwrap(), &mut receiver, &handle),
                );
                assert!(requested.is_empty());
                drop(idle);
                drop((a, b));
            }
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
            let handle = local(&receiver, &pair.actors[1]);
            assert_eq!(
                receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                FileFetchPhase::Pending
            );
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
