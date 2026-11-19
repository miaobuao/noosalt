use protocol_types::inventory::{InventoryIndex, InventoryPrefix};

use super::*;

#[path = "inventory/invalidated.rs"]
mod invalidated;

async fn response<'c>(
    fetch: MetadataFetch<'c>,
    send: &mut iroh::endpoint::SendStream,
    recv: &mut iroh::endpoint::RecvStream,
    expected: ReplicaMetadataRequest,
    response: ReplicaMetadataResponse,
) -> MetadataFetch<'c> {
    let (fetch, ()) = tokio::join!(fetch.exchange(), async {
        assert_eq!(
            raw_read(recv, RESPONSE_BUDGET).await,
            expected.to_canonical_bytes()
        );
        raw_write(send, &response.to_canonical_bytes()).await;
    });
    fetch.unwrap()
}

#[tokio::test]
async fn directory_reconciliation_uses_the_same_intake_and_candidate_transactions() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let head = large_directory(&mut sender, &pair.actors[0]);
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
            inventory_scope(ResourceKind::Directory),
        )
        .await;
        let fetch = client.begin_reconcile(&receiver, &[]).unwrap();
        let ((), commands) = tokio::join!(serve(server, &sender), drive(fetch, &mut receiver));
        assert_eq!(
            commands
                .iter()
                .filter(|command| matches!(command, ReplicaMetadataRequest::Fact(_)))
                .count(),
            2
        );
        let kernel = receiver.kernel().unwrap();
        assert_eq!(kernel.retained_fact_count(), 2);
        let read = kernel
            .open_read(&pair.actors[1].caller(kernel), DOMAIN, RESOURCE, &[])
            .unwrap();
        assert_eq!(
            kernel.read_fact(&read, head.id()).unwrap().original(),
            head.original()
        );
        assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(head.id()));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn forged_inventory_scope_proof_and_unavailable_hints_never_become_accepted_originals() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
        let kernel = receiver.kernel().unwrap();
        let view = kernel
            .open_replica_view(link.session(), link.observation(), target(), &[])
            .unwrap();
        let snapshot = kernel
            .open_replica_inventory_snapshot(&view, link.observation(), ResourceKind::File)
            .unwrap();
        let context = kernel
            .replica_inventory_commitment(&snapshot, link.observation())
            .unwrap()
            .scope;
        let hint = FactId::from_object_id(ObjectId::from_bytes([0x55; 32]));
        let index = InventoryIndex::new(context, CanonicalSet::new(vec![hint]));
        for fault in 0..3 {
            let scope = inventory_scope(ResourceKind::File);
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
            let mut fetch = client.unwrap().begin_reconcile(&receiver, &[]).unwrap();
            assert_eq!(
                fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Commitment)
            );
            let mut commitment = index.commitment();
            if fault == 0 {
                commitment.scope.kind = ResourceKind::Directory;
            }
            let mut fetch = response(
                fetch,
                &mut send,
                &mut recv,
                ReplicaMetadataRequest::Commitment,
                ReplicaMetadataResponse::Commitment(commitment),
            )
            .await;
            if fault == 0 {
                assert!(matches!(
                    fetch.advance(&mut receiver, &mut NoEntropy),
                    Err(TransportError::Service(IntentError::Rule(
                        RuleError::WrongScope
                    )))
                ));
                assert!(matches!(
                    fetch.advance(&mut receiver, &mut NoEntropy),
                    Err(TransportError::Finished)
                ));
            } else {
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    MetadataFetchProgress::Compared
                );
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Probe(
                        InventoryPrefix::root()
                    ))
                );
                let proof = if fault == 1 {
                    InventoryIndex::new(context, CanonicalSet::new(vec![]))
                        .probe(InventoryPrefix::root())
                } else {
                    index.probe(InventoryPrefix::root())
                };
                fetch = response(
                    fetch,
                    &mut send,
                    &mut recv,
                    ReplicaMetadataRequest::Probe(InventoryPrefix::root()),
                    ReplicaMetadataResponse::Probe(proof),
                )
                .await;
                if fault == 1 {
                    assert!(matches!(
                        fetch.advance(&mut receiver, &mut NoEntropy),
                        Err(TransportError::Service(IntentError::Decode(_)))
                    ));
                } else {
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::Compared
                    );
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::Compared
                    );
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(hint))
                    );
                    fetch = response(
                        fetch,
                        &mut send,
                        &mut recv,
                        ReplicaMetadataRequest::Fact(hint),
                        ReplicaMetadataResponse::Unavailable,
                    )
                    .await;
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::Unavailable(hint)
                    );
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::Unavailable(hint)
                    );
                    fetch.retry_unavailable().unwrap();
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        MetadataFetchProgress::NeedsNetwork(ReplicaMetadataRequest::Fact(hint))
                    );
                }
            }
            assert!(fetch.finish(&receiver).is_err());
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        }
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}
