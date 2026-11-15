use super::*;

#[derive(Default)]
struct Audit {
    reads: Cell<usize>,
    commits: Cell<usize>,
}

struct Audited {
    inner: TestRepository,
    audit: Rc<Audit>,
}

impl Repository for Audited {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, id: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.audit.reads.set(self.audit.reads.get() + 1);
        self.inner.read(id)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.audit.commits.set(self.audit.commits.get() + 1);
        self.inner.commit(transaction)
    }
}

async fn response<'c>(
    fetch: MetadataFetch<'c>,
    server: MetadataServer<'c>,
    sender: &Session,
    expected: FactId,
) -> (MetadataFetch<'c>, MetadataServer<'c>) {
    let (fetch, server) = tokio::join!(fetch.exchange(), async {
        let request = server.receive().await.unwrap().unwrap();
        assert_eq!(request.command(), ReplicaMetadataRequest::Fact(expected));
        let mut reply = request.prepare_reply(sender).unwrap();
        poll_fn(|cx| reply.poll_send(sender, cx)).await.unwrap()
    });
    (fetch.unwrap(), server)
}

#[derive(Clone, Copy, Debug)]
enum Next {
    Retry,
    OtherIntake,
    Lock,
    Recovery,
    Drop,
}

#[tokio::test]
async fn unavailable_pauses_only_this_source_until_explicit_retry_or_original_durable_arrival() {
    use resource_service::{FileFetchIntent, FileFetchPhase};
    use resource_types::replication::ReplicaBodySelection;

    deadline(async {
        for next in [
            Next::Retry,
            Next::OtherIntake,
            Next::Lock,
            Next::Recovery,
            Next::Drop,
        ] {
            let pair = Pair::new().await;
            let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
            let audit = Rc::<Audit>::default();
            let (mut receiver, _) = setup(
                Audited {
                    inner: TestRepository::default(),
                    audit: audit.clone(),
                },
                &pair.actors,
                1,
                true,
            );
            let root = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
            sender
                .retain_history_candidate(root.original(), &mut Entropy(0x70))
                .unwrap();
            let head = file(
                sender.kernel().unwrap(),
                &pair.actors[0],
                vec![root.id()],
                2,
            );
            // Root exists at the source, but the requested child does not yet.
            let kernel = receiver.kernel().unwrap();
            let handle = kernel
                .open_local_work(&pair.actors[1].caller(kernel))
                .unwrap();
            let wish = FileFetchId::from_bytes([0x91; 32]);
            receiver
                .request_file_fetch(
                    &handle,
                    wish,
                    FileFetchIntent {
                        target: target(),
                        version: head.id(),
                        selection: ReplicaBodySelection::Full,
                    },
                    &mut Entropy(0x71),
                )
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
            let opening = b
                .begin_metadata(
                    receiver.kernel().unwrap(),
                    ReplicaMetadataScope::Facts { target: target() },
                    RESPONSE_BUDGET,
                )
                .unwrap();
            let (client, incoming) = tokio::join!(opening.open(), accept_metadata(&a));
            let server = incoming.unwrap().qualify(&sender, &[]).unwrap();
            let mut fetch = client
                .unwrap()
                .begin_file_fetch(&receiver, &handle, wish)
                .unwrap();
            assert!(matches!(
                fetch.retry_unavailable(),
                Err(TransportError::WrongProtocol)
            ));
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(head.id()))
            );
            assert!(matches!(
                fetch.retry_unavailable(),
                Err(TransportError::WrongProtocol)
            ));
            let (mut fetch, mut server) = response(fetch, server, &sender, head.id()).await;
            assert!(matches!(
                fetch.retry_unavailable(),
                Err(TransportError::WrongProtocol)
            ));
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::Unavailable(head.id())
            );
            let before = (audit.reads.get(), audit.commits.get());
            let control = receiver.kernel().unwrap().control_checkpoint();
            for _ in 0..4 {
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    MetadataFetchProgress::Unavailable(head.id())
                );
            }
            assert_eq!((audit.reads.get(), audit.commits.get()), before);
            assert_eq!(receiver.kernel().unwrap().control_checkpoint(), control);
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
            // Source arrival is not a local fact or an implicit retry trigger.
            sender
                .retain_history_candidate(head.original(), &mut Entropy(0x72))
                .unwrap();
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::Unavailable(head.id())
            );
            assert_eq!((audit.reads.get(), audit.commits.get()), before);
            match next {
                Next::Retry | Next::OtherIntake => {
                    if matches!(next, Next::Retry) {
                        fetch.retry_unavailable().unwrap();
                        assert_eq!((audit.reads.get(), audit.commits.get()), before);
                        assert!(matches!(
                            fetch.retry_unavailable(),
                            Err(TransportError::WrongProtocol)
                        ));
                        assert_eq!(
                            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                            MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(
                                head.id()
                            ))
                        );
                        (fetch, server) = response(fetch, server, &sender, head.id()).await;
                        assert_eq!(
                            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                            MetadataFetchProgress::WaitingDependencies(head.id())
                        );
                        assert_eq!(
                            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                            MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(
                                root.id()
                            ))
                        );
                        (fetch, server) = response(fetch, server, &sender, root.id()).await;
                        assert_eq!(
                            fetch.advance(&mut receiver, &mut Entropy(0x73)).unwrap(),
                            MetadataFetchProgress::Retained(root.id())
                        );
                        assert_eq!(
                            fetch.advance(&mut receiver, &mut Entropy(0x74)).unwrap(),
                            MetadataFetchProgress::Retained(head.id())
                        );
                    } else {
                        // A separately qualified ordinary intake, not the
                        // negative network reply, supplies the missing originals.
                        let intake = receiver
                            .kernel()
                            .unwrap()
                            .open_replica_intake(b.session(), b.observation(), target())
                            .unwrap();
                        for fact in [&root, &head] {
                            receiver
                                .receive_replica_candidate(
                                    &intake,
                                    b.observation(),
                                    fact.id(),
                                    fact.original(),
                                    &mut Entropy(0x75),
                                )
                                .unwrap();
                        }
                        let before = (audit.reads.get(), audit.commits.get());
                        assert_eq!(
                            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                            MetadataFetchProgress::Retained(head.id())
                        );
                        assert_eq!((audit.reads.get(), audit.commits.get()), before);
                    }
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::Complete
                    );
                    assert!(matches!(
                        fetch.retry_unavailable(),
                        Err(TransportError::WrongProtocol)
                    ));
                    fetch.finish(&receiver).unwrap();
                    assert!(server.receive().await.unwrap().is_none());
                }
                Next::Lock => {
                    receiver.lock().unwrap();
                    fetch.retry_unavailable().unwrap();
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::Locked
                        )))
                    ));
                    receiver
                        .unlock(pair.actors[1].subject, &pair.actors[1].device)
                        .unwrap();
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::StaleGeneration
                        )))
                    ));
                    assert_eq!((audit.reads.get(), audit.commits.get()), before);
                    drop((fetch, server));
                }
                Next::Recovery => {
                    receiver.recover(&mut Entropy(0xf5)).unwrap();
                    let before = (audit.reads.get(), audit.commits.get());
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::StaleGeneration
                        )))
                    ));
                    fetch.retry_unavailable().unwrap();
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::Rule(
                            RuleError::StaleGeneration
                        )))
                    ));
                    assert_eq!((audit.reads.get(), audit.commits.get()), before);
                    drop((fetch, server));
                }
                Next::Drop => {
                    assert!(matches!(
                        fetch.exchange().await,
                        Err(TransportError::WrongProtocol)
                    ));
                    assert!(server.receive().await.is_err());
                    assert_eq!((audit.reads.get(), audit.commits.get()), before);
                }
            }
            let kernel = receiver.kernel().unwrap();
            let handle = kernel
                .open_local_work(&pair.actors[1].caller(kernel))
                .unwrap();
            assert_eq!(
                receiver.file_fetch_status(&handle, wish).unwrap().phase,
                FileFetchPhase::Pending
            );
            drop((a, b));
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn repeated_negative_ancestor_replies_preserve_the_buffered_original_and_causal_work() {
    deadline(async {
        let pair = RawPair::new().await;
        let audit = Rc::<Audit>::default();
        let (mut receiver, _) = setup(
            Audited {
                inner: TestRepository::default(),
                audit: audit.clone(),
            },
            &pair.actors,
            0,
            true,
        );
        let root = file(receiver.kernel().unwrap(), &pair.actors[0], vec![], 1);
        let head = file(
            receiver.kernel().unwrap(),
            &pair.actors[0],
            vec![root.id()],
            2,
        );
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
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
            .begin_fetch(&receiver, &CanonicalSet::new(vec![head.id()]))
            .unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(head.id()))
        );
        let (result, ()) = tokio::join!(fetch.exchange(), async {
            assert_eq!(
                raw_read(&mut recv, RESPONSE_BUDGET).await,
                ReplicaMetadataRequest::Fact(head.id()).to_canonical_bytes()
            );
            raw_write(
                &mut send,
                &ReplicaMetadataResponse::Fact(Box::new(head.original().clone()))
                    .to_canonical_bytes(),
            )
            .await;
        });
        let mut fetch = result.unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::WaitingDependencies(head.id())
        );
        for _ in 0..2 {
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(root.id()))
            );
            let (result, ()) = tokio::join!(fetch.exchange(), async {
                assert_eq!(
                    raw_read(&mut recv, RESPONSE_BUDGET).await,
                    ReplicaMetadataRequest::Fact(root.id()).to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaMetadataResponse::Unavailable.to_canonical_bytes(),
                )
                .await;
            });
            fetch = result.unwrap();
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::Unavailable(root.id())
            );
            let before = (audit.reads.get(), audit.commits.get());
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::Unavailable(root.id())
            );
            assert_eq!((audit.reads.get(), audit.commits.get()), before);
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
            fetch.retry_unavailable().unwrap();
        }
        // The explicit retry can still be superseded by a separate ordinary
        // receiver; it never forces duplicate network or material work.
        let intake = receiver
            .kernel()
            .unwrap()
            .open_replica_intake(link.session(), link.observation(), target())
            .unwrap();
        receiver
            .receive_replica_candidate(
                &intake,
                link.observation(),
                root.id(),
                root.original(),
                &mut Entropy(0x73),
            )
            .unwrap();
        let before = (audit.reads.get(), audit.commits.get());
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::Retained(root.id())
        );
        assert_eq!((audit.reads.get(), audit.commits.get()), before);
        assert_eq!(
            fetch.advance(&mut receiver, &mut Entropy(0x74)).unwrap(),
            MetadataFetchProgress::Retained(head.id())
        );
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            MetadataFetchProgress::Complete
        );
        fetch.finish(&receiver).unwrap();
        assert!(recv.read_to_end(0).await.unwrap().is_empty());
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}
