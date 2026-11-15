use resource_core::LocalWorkHandle;
use resource_iroh::FileBodyFetch;
use resource_service::{FileFetchIntent, FileFetchPhase, FileFetchStatus};

use super::*;

#[path = "intents/closed.rs"]
mod closed;
#[path = "intents/metadata.rs"]
mod metadata;
#[path = "intents/network_closed.rs"]
mod network_closed;
#[path = "intents/qualification.rs"]
mod qualification;
#[path = "intents/sources.rs"]
mod sources;

const FETCH: FileFetchId = FileFetchId::from_bytes([0x91; 32]);

fn local(receiver: &Session, actor: &Actor) -> LocalWorkHandle {
    let kernel = receiver.kernel().unwrap();
    kernel.open_local_work(&actor.caller(kernel)).unwrap()
}

fn request(
    receiver: &mut Session,
    handle: &LocalWorkHandle,
    id: FileFetchId,
    scope: &ReplicaBodyScope,
) {
    receiver
        .request_file_fetch(
            handle,
            id,
            FileFetchIntent {
                target: scope.target,
                version: scope.version,
                selection: scope.selection.clone(),
            },
            &mut Entropy(0x77),
        )
        .unwrap();
}

async fn complete<'c, 'k>(
    mut fetch: FileBodyFetch<'c, 'k>,
    receiver: &mut Session,
    objects: &mut Objects,
) -> FileBodyFetch<'c, 'k> {
    loop {
        match fetch
            .advance(receiver, objects, &mut Entropy(0x79))
            .unwrap()
        {
            BodyFetchProgress::NeedsNetwork => fetch = fetch.exchange().await.unwrap(),
            BodyFetchProgress::WaitingForShared => fetch = fetch.wait_for_shared().await.unwrap(),
            BodyFetchProgress::Complete => return fetch,
            BodyFetchProgress::Discarded(_)
            | BodyFetchProgress::Retained(_)
            | BodyFetchProgress::Staged(_) => {}
        }
    }
}

fn finish(
    fetch: FileBodyFetch<'_, '_>,
    receiver: &mut Session,
    objects: &Objects,
    handle: &LocalWorkHandle,
) -> FileFetchStatus {
    fetch
        .finish(receiver, objects, handle, &mut Entropy(0x7a))
        .unwrap()
}

#[tokio::test]
async fn paused_network_intent_reopens_the_exact_version_from_cache_with_fresh_credentials() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"first\0", b"\xffsecond"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(fact.id(), ReplicaBodySelection::Full);
        request(&mut receiver, &handle, FETCH, &scope);
        let key = index();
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
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            scope.clone(),
        )
        .await;
        let mut fetch = client
            .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
            .unwrap();
        assert_eq!(
            (fetch.id(), fetch.target(), fetch.version()),
            (FETCH, target(), fact.id())
        );
        let (server, ()) = tokio::join!(
            async {
                let mut reply = server
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .prepare_reply(&sender, &objects)
                    .unwrap();
                poll_fn(|cx| reply.poll_send(&sender, &objects, cx))
                    .await
                    .unwrap()
            },
            async {
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut received, &mut NoEntropy)
                        .unwrap(),
                    BodyFetchProgress::NeedsNetwork
                );
                fetch = fetch.exchange().await.unwrap();
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut received, &mut NoEntropy)
                        .unwrap(),
                    BodyFetchProgress::Staged(body.ordered[0].id())
                );
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut received, &mut Entropy(0x79))
                        .unwrap(),
                    BodyFetchProgress::Retained(body.ordered[0].id())
                );
                drop(fetch);
            }
        );
        assert!(server.receive().await.is_err());
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Pending
        );
        assert_eq!(received.bytes.len(), 1);
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
        let mut receiver = ResourceSession::open(
            receiver.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0xf5),
        )
        .unwrap();
        assert!(receiver.file_fetch_status(&handle, FETCH).is_err());
        let handle = local(&receiver, &pair.actors[1]);
        assert_eq!(
            receiver
                .pending_file_fetches(&handle)
                .unwrap()
                .next()
                .unwrap()
                .id,
            FETCH
        );
        assert_eq!(
            receiver
                .plan_collection(&CanonicalSet::new(vec![body.ordered[0].id()]))
                .unwrap()
                .objects()
                .len(),
            1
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
        let (server, client) =
            open([&a, &b], &mut sender, &mut objects, &receiver, &key, scope).await;
        let fetch = client
            .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
            .unwrap();
        let ((), status) = tokio::join!(serve(server, &sender, &objects), async {
            let fetch = complete(fetch, &mut receiver, &mut received).await;
            finish(fetch, &mut receiver, &received, &handle)
        });
        assert_eq!(status.phase, FileFetchPhase::Acquired);
        assert_eq!(
            receiver
                .plan_collection(&body.ids())
                .unwrap()
                .objects()
                .len(),
            3
        );
        assert_eq!(received.bytes.len(), 3);
        received.bytes.clear();
        assert_eq!(receiver.file_fetch_status(&handle, FETCH), Ok(&status));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn persistent_network_scope_and_receiver_reject_before_io_and_empty_fin_is_not_body_presence()
{
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"not acquired by an empty interval"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let bob = local(&receiver, &pair.actors[1]);
        let alice = local(&receiver, &pair.actors[0]);
        let full = scope(fact.id(), ReplicaBodySelection::Full);
        for handle in [&alice, &bob] {
            request(&mut receiver, handle, FETCH, &full);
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
        for (selection, handle, error) in [
            (
                ReplicaBodySelection::Range(0..1),
                &bob,
                RuleError::WrongScope,
            ),
            (ReplicaBodySelection::Full, &alice, RuleError::WrongSubject),
        ] {
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope(fact.id(), selection),
            )
            .await;
            assert!(matches!(
                client.begin_file_fetch(&mut receiver, &mut received, handle, FETCH, &key, &[]),
                Err(TransportError::Rule(actual)
                    | TransportError::Service(IntentError::Rule(actual))) if actual == error
            ));
            assert!(server.receive().await.is_err());
            assert_eq!(
                (
                    received.recoveries,
                    received.reads.get(),
                    received.bytes.len()
                ),
                (0, 0, 0)
            );
        }
        let empty_id = FileFetchId::from_bytes([0x92; 32]);
        let empty = scope(fact.id(), ReplicaBodySelection::Range(0..0));
        request(&mut receiver, &bob, empty_id, &empty);
        let (server, client) =
            open([&a, &b], &mut sender, &mut objects, &receiver, &key, empty).await;
        let fetch = client
            .begin_file_fetch(&mut receiver, &mut received, &bob, empty_id, &key, &[])
            .unwrap();
        assert_eq!(
            finish(fetch, &mut receiver, &received, &bob).phase,
            FileFetchPhase::Acquired
        );
        assert!(server.receive().await.unwrap().is_none());
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len()
            ),
            (0, 0, 0)
        );
        let (server, client) =
            open([&a, &b], &mut sender, &mut objects, &receiver, &key, full).await;
        let mut fetch = client
            .begin_file_fetch(&mut receiver, &mut received, &bob, FETCH, &key, &[])
            .unwrap();
        receiver.lock().unwrap();
        let io = (received.recoveries, received.reads.get());
        assert!(matches!(
            fetch.advance(&mut receiver, &mut received, &mut NoEntropy),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::Locked
            )))
        ));
        assert_eq!((received.recoveries, received.reads.get()), io);
        drop(fetch);
        assert!(server.receive().await.is_err());
        receiver
            .unlock(pair.actors[1].subject, &pair.actors[1].device)
            .unwrap();
        let bob = local(&receiver, &pair.actors[1]);
        assert_eq!(
            receiver.file_fetch_status(&bob, FETCH).unwrap().phase,
            FileFetchPhase::Pending
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn cancelling_one_persistent_network_intent_wakes_but_does_not_cancel_the_other() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"shared request"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(fact.id(), ReplicaBodySelection::Full);
        let second = FileFetchId::from_bytes([0x92; 32]);
        for id in [FETCH, second] {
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
        let (server_a, client_a) = open(
            [&a, &b],
            &mut sender,
            &mut objects,
            &receiver,
            &key,
            scope.clone(),
        )
        .await;
        let (server_b, client_b) =
            open([&a, &b], &mut sender, &mut objects, &receiver, &key, scope).await;
        let mut leader = client_a
            .begin_file_fetch(&mut receiver, &mut received, &handle, FETCH, &key, &[])
            .unwrap();
        let mut waiter = client_b
            .begin_file_fetch(&mut receiver, &mut received, &handle, second, &key, &[])
            .unwrap();
        assert_eq!(
            leader
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::NeedsNetwork
        );
        assert_eq!(
            waiter
                .advance(&mut receiver, &mut received, &mut NoEntropy)
                .unwrap(),
            BodyFetchProgress::WaitingForShared
        );
        let waiting = waiter.wait_for_shared();
        let cancelled = receiver
            .cancel_file_fetch(&handle, FETCH, &mut Entropy(0x77))
            .unwrap();
        assert_eq!(cancelled.phase, FileFetchPhase::Cancelled);
        drop(leader);
        assert!(server_a.receive().await.is_err());
        let waiter = waiting.await.unwrap();
        let ((), status) = tokio::join!(serve(server_b, &sender, &objects), async {
            let waiter = complete(waiter, &mut receiver, &mut received).await;
            finish(waiter, &mut receiver, &received, &handle)
        });
        assert_eq!(
            (status.id, status.phase),
            (second, FileFetchPhase::Acquired)
        );
        assert_eq!(receiver.file_fetch_status(&handle, FETCH), Ok(&cancelled));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn failed_source_keeps_its_wish_but_cannot_occupy_the_next_local_turn() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"one source failure must not block another wish"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let handle = local(&receiver, &pair.actors[1]);
        let second = FileFetchId::from_bytes([0x01; 32]);
        request(
            &mut receiver,
            &handle,
            FETCH,
            &scope(fact.id(), ReplicaBodySelection::Full),
        );
        request(
            &mut receiver,
            &handle,
            second,
            &scope(fact.id(), ReplicaBodySelection::Range(1..2)),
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
        let key = index();
        for expected in [FETCH, second] {
            let selected = receiver.next_file_fetch(&handle).unwrap().unwrap().clone();
            assert_eq!(selected.id, expected);
            let selected_scope = ReplicaBodyScope {
                target: selected.intent.target,
                version: selected.intent.version,
                selection: selected.intent.selection,
            };
            let (server, client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                selected_scope,
            )
            .await;
            let mut fetch = client
                .begin_file_fetch(
                    &mut receiver,
                    &mut received,
                    &handle,
                    selected.id,
                    &key,
                    &[],
                )
                .unwrap();
            if selected.id == FETCH {
                assert_eq!(
                    fetch
                        .advance(&mut receiver, &mut received, &mut NoEntropy)
                        .unwrap(),
                    BodyFetchProgress::NeedsNetwork
                );
                drop(server);
                assert!(fetch.exchange().await.is_err());
            } else {
                let ((), status) = tokio::join!(serve(server, &sender, &objects), async {
                    let fetch = complete(fetch, &mut receiver, &mut received).await;
                    finish(fetch, &mut receiver, &received, &handle)
                });
                assert_eq!(
                    (status.id, status.phase),
                    (second, FileFetchPhase::Acquired)
                );
            }
        }
        assert_eq!(received.bytes.len(), 2);
        assert_eq!(
            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
            FileFetchPhase::Pending
        );
        assert_eq!(
            receiver.next_file_fetch(&handle).unwrap().unwrap().id,
            FETCH
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
