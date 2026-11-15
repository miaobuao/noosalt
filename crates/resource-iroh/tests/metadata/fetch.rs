use std::cell::Cell;
use std::rc::Rc;

use resource_core::repository::{RepositoryError, RepositoryTransaction, StoredRecord};
use resource_iroh::{MetadataFetch, MetadataFetchProgress};

use super::*;

#[path = "fetch/inventory.rs"]
mod inventory;

pub(super) async fn serve<'c, R: Repository>(
    mut server: MetadataServer<'c>,
    sender: &ResourceSession<R>,
) {
    while let Some(request) = server.receive().await.unwrap() {
        let mut reply = request.prepare_reply(sender).unwrap();
        server = poll_fn(|cx| reply.poll_send(sender, cx)).await.unwrap();
    }
}

pub(super) async fn drive<R: Repository>(
    mut fetch: MetadataFetch<'_>,
    receiver: &mut ResourceSession<R>,
) -> Vec<ReplicaMetadataRequest> {
    assert_eq!(fetch.target(), target());
    let mut commands = Vec::new();
    loop {
        let before = receiver.kernel().unwrap().retained_fact_count();
        let progress = fetch.advance(receiver, &mut Entropy(0x79)).unwrap();
        if !matches!(progress, MetadataFetchProgress::Retained(_)) {
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), before);
        }
        match progress {
            MetadataFetchProgress::NeedsNetwork(command) => {
                commands.push(command);
                fetch = fetch.exchange().await.unwrap();
            }
            MetadataFetchProgress::Compared
            | MetadataFetchProgress::WaitingDependencies(_)
            | MetadataFetchProgress::Retained(_) => {}
            MetadataFetchProgress::Unavailable(id) => panic!("source lost {id:?}"),
            MetadataFetchProgress::Complete => break,
        }
    }
    fetch.finish(receiver).unwrap();
    commands
}

struct ReadFault<R> {
    inner: R,
    fail: Rc<Cell<bool>>,
    reads: Rc<Cell<usize>>,
}

impl<R: Repository> Repository for ReadFault<R> {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, id: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        if self.fail.replace(false) {
            return Err(RepositoryError::Unavailable);
        }
        self.inner.read(id)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

#[tokio::test]
async fn exact_fact_driver_keeps_dependency_ciphertext_and_skips_already_retained_inputs() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let fail = Rc::new(Cell::new(false));
        let reads = Rc::new(Cell::new(0));
        let (mut receiver, _) = setup(
            ReadFault {
                inner: TestRepository::default(),
                fail: fail.clone(),
                reads: reads.clone(),
            },
            &pair.actors,
            1,
            true,
        );
        let root = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
        sender
            .retain_history_candidate(root.original(), &mut Entropy(0x70))
            .unwrap();
        let child = file(
            sender.kernel().unwrap(),
            &pair.actors[0],
            vec![root.id()],
            2,
        );
        sender
            .retain_history_candidate(child.original(), &mut Entropy(0x71))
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
        let scope = ReplicaMetadataScope::Facts { target: target() };
        let opening = b
            .begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), accept_metadata(&a));
        let mut server = incoming.unwrap().qualify(&sender, &[]).unwrap();
        let seeds = CanonicalSet::new(vec![child.id()]);
        let mut fetch = client.unwrap().begin_fetch(&receiver, &seeds).unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(child.id()))
        );
        let (next_server, result) = tokio::join!(
            async {
                let mut reply = server
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .prepare_reply(&sender)
                    .unwrap();
                poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap()
            },
            fetch.exchange()
        );
        server = next_server;
        let mut fetch = result.unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::WaitingDependencies(child.id())
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        let ((), commands) = tokio::join!(serve(server, &sender), drive(fetch, &mut receiver));
        assert_eq!(commands, vec![ReplicaMetadataRequest::Fact(root.id())]);
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        let opening = b
            .begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), accept_metadata(&a));
        let server = incoming.unwrap().qualify(&sender, &[]).unwrap();
        let fetch = client.unwrap().begin_fetch(&receiver, &seeds).unwrap();
        let before = reads.get();
        let ((), commands) = tokio::join!(serve(server, &sender), drive(fetch, &mut receiver));
        assert!(commands.is_empty());
        assert_eq!(reads.get(), before);
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn unavailable_substituted_and_late_decoded_originals_never_complete_a_fetch() {
    deadline(async {
        let pair = RawPair::new().await;
        let fail = Rc::new(Cell::new(false));
        let (mut receiver, _) = setup(
            ReadFault {
                inner: TestRepository::default(),
                fail: fail.clone(),
                reads: Rc::default(),
            },
            &pair.actors,
            0,
            true,
        );
        let root = file(receiver.kernel().unwrap(), &pair.actors[0], vec![], 1);
        let substitute = file(receiver.kernel().unwrap(), &pair.actors[0], vec![], 2);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let mut link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
        for fault in 0..4 {
            let scope = ReplicaMetadataScope::Facts { target: target() };
            let opening = link
                .begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
                .unwrap();
            let (client, (mut send, mut recv)) = tokio::join!(opening.open(), async {
                let (send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, RESPONSE_BUDGET).await,
                    scope.to_canonical_bytes()
                );
                (send, recv)
            });
            let mut fetch = client
                .unwrap()
                .begin_fetch(&receiver, &CanonicalSet::new(vec![root.id()]))
                .unwrap();
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(root.id()))
            );
            let (result, ()) = tokio::join!(fetch.exchange(), async {
                assert_eq!(
                    raw_read(&mut recv, RESPONSE_BUDGET).await,
                    ReplicaMetadataRequest::Fact(root.id()).to_canonical_bytes()
                );
                let response = match fault {
                    0 => ReplicaMetadataResponse::Unavailable,
                    1 => ReplicaMetadataResponse::Fact(Box::new(substitute.original().clone())),
                    2 | 3 => ReplicaMetadataResponse::Fact(Box::new(root.original().clone())),
                    _ => unreachable!(),
                };
                raw_write(&mut send, &response.to_canonical_bytes()).await;
            });
            let mut fetch = result.unwrap();
            if fault == 2 {
                receiver.lock().unwrap();
            } else if fault == 3 {
                fail.set(true);
            }
            let result = fetch.advance(&mut receiver, &mut NoEntropy);
            match fault {
                0 => {
                    assert_eq!(
                        result.unwrap(),
                        MetadataFetchProgress::Unavailable(root.id())
                    );
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(
                            root.id()
                        ))
                    );
                }
                1 => assert!(matches!(
                    result,
                    Err(TransportError::Service(IntentError::Rule(
                        RuleError::WrongScope
                    )))
                )),
                2 => {
                    assert!(matches!(
                        result,
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::Locked
                        )))
                    ));
                    receiver
                        .unlock(pair.actors[0].subject, &pair.actors[0].device)
                        .unwrap();
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::StaleGeneration
                        )))
                    ));
                }
                3 => {
                    assert!(matches!(
                        result,
                        Err(TransportError::Service(IntentError::Repository(
                            RepositoryError::Unavailable
                        )))
                    ));
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::RecoveryRequired))
                    ));
                    receiver.recover(&mut Entropy(0x7a)).unwrap();
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::StaleGeneration
                        )))
                    ));
                }
                _ => unreachable!(),
            }
            assert!(fetch.finish(&receiver).is_err());
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
            if fault >= 2 {
                link = authenticate_raw(
                    link.into_transport(),
                    &raw,
                    &pair.actors,
                    receiver.kernel().unwrap(),
                )
                .await;
            }
        }
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn cancelling_an_exchange_or_buffered_dependencies_restarts_from_only_durable_candidates() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let root = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
        sender
            .retain_history_candidate(root.original(), &mut Entropy(0x70))
            .unwrap();
        let child = file(
            sender.kernel().unwrap(),
            &pair.actors[0],
            vec![root.id()],
            2,
        );
        sender
            .retain_history_candidate(child.original(), &mut Entropy(0x71))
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
        let scope = ReplicaMetadataScope::Facts { target: target() };
        let seeds = CanonicalSet::new(vec![child.id()]);
        for cancel_buffered in [false, true] {
            let (server, client) = open([&a, &b], &sender, &receiver, scope).await;
            let mut fetch = client.begin_fetch(&receiver, &seeds).unwrap();
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(child.id()))
            );
            let mut exchange = Box::pin(fetch.exchange());
            let request = tokio::select! {
                request = server.receive() => request.unwrap().unwrap(),
                _ = &mut exchange => panic!("source has not replied"),
            };
            if cancel_buffered {
                let mut reply = request.prepare_reply(&sender).unwrap();
                let (server, result) =
                    tokio::join!(poll_fn(|cx| reply.poll_send(&sender, cx)), exchange);
                let mut fetch = result.unwrap();
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    MetadataFetchProgress::WaitingDependencies(child.id())
                );
                drop(fetch);
                assert!(server.unwrap().receive().await.is_err());
            } else {
                drop(exchange);
                drop(request);
            }
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        }
        let (server, client) = open([&a, &b], &sender, &receiver, scope).await;
        let fetch = client.begin_fetch(&receiver, &seeds).unwrap();
        let ((), commands) = tokio::join!(serve(server, &sender), drive(fetch, &mut receiver));
        assert_eq!(
            commands,
            vec![
                ReplicaMetadataRequest::Fact(child.id()),
                ReplicaMetadataRequest::Fact(root.id())
            ]
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
