use super::*;

#[cfg(unix)]
#[tokio::test]
async fn real_metadata_inventory_and_dependency_rounds_recover_from_the_original_sqlite_journal() {
    use resource_repository::SqliteRepository;
    use resource_service::ReplicaInventoryStep;

    deadline(async {
        let pair = Pair::new().await;
        let scratch = Scratch::new();
        let path = scratch.0.join("receiver.sqlite");
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(
            SqliteRepository::create(&path).unwrap(),
            &pair.actors,
            1,
            true,
        );
        let mut facts = Vec::new();
        for seed in 1..=3 {
            let parents = facts
                .last()
                .map(|fact: &resource_core::files::OpenedResourceFact| fact.id())
                .into_iter()
                .collect();
            let fact = file(sender.kernel().unwrap(), &pair.actors[0], parents, seed);
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                .unwrap();
            facts.push(fact);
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
        let scope = inventory_scope(ResourceKind::File);
        let opening = b
            .begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
            .unwrap();
        let (client, server) = tokio::join!(opening.open(), a.accept_metadata());
        let mut client = client.unwrap();
        let mut server = server.unwrap().qualify(&sender, &[]).unwrap();
        let response;
        (server, client, response) =
            exchange(&sender, server, client, ReplicaMetadataRequest::Commitment).await;
        let ReplicaMetadataResponse::Commitment(commitment) = response else {
            panic!("not a commitment")
        };
        let view = receiver
            .kernel()
            .unwrap()
            .open_replica_view(b.session(), b.observation(), target(), &[])
            .unwrap();
        let snapshot = receiver
            .kernel()
            .unwrap()
            .open_replica_inventory_snapshot(&view, b.observation(), ResourceKind::File)
            .unwrap();
        let mut inventory = receiver
            .begin_replica_inventory(snapshot, b.observation(), commitment)
            .unwrap();
        while let ReplicaInventoryStep::Probe(prefix) = receiver
            .advance_replica_inventory(&mut inventory, b.observation())
            .unwrap()
        {
            let response;
            (server, client, response) = exchange(
                &sender,
                server,
                client,
                ReplicaMetadataRequest::Probe(prefix),
            )
            .await;
            let ReplicaMetadataResponse::Probe(proof) = response else {
                panic!("not an inventory proof")
            };
            let _input = receiver
                .supply_replica_inventory(&mut inventory, b.observation(), prefix, &proof)
                .unwrap();
        }
        let missing = receiver
            .replica_inventory_difference(&inventory, b.observation())
            .unwrap()
            .unwrap()
            .clone();
        assert_eq!(
            missing,
            CanonicalSet::new(facts.iter().map(|fact| fact.id()).collect())
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        let intake = receiver
            .kernel()
            .unwrap()
            .open_replica_intake(b.session(), b.observation(), target())
            .unwrap();
        // Deliberately start at the child: arrival and QUIC success must not
        // bypass missing ancestors or the ordinary candidate transaction.
        let mut round = receiver
            .begin_replica_metadata(
                intake,
                b.observation(),
                &CanonicalSet::new(vec![facts[2].id()]),
            )
            .unwrap();
        loop {
            match receiver
                .advance_replica_metadata(&mut round, b.observation(), &mut Entropy(0x71))
                .unwrap()
            {
                ReplicaMetadataStep::Fetch(id) => {
                    let response;
                    (server, client, response) =
                        exchange(&sender, server, client, ReplicaMetadataRequest::Fact(id)).await;
                    let ReplicaMetadataResponse::Fact(original) = response else {
                        panic!("not the requested original")
                    };
                    assert_eq!(original.id(), id);
                    assert_eq!(
                        original.as_ref(),
                        facts
                            .iter()
                            .find(|fact| fact.id() == id)
                            .unwrap()
                            .original()
                    );
                    let _input = receiver
                        .supply_replica_metadata(
                            &mut round,
                            b.observation(),
                            id,
                            &original,
                            &mut Entropy(0x72),
                        )
                        .unwrap();
                }
                ReplicaMetadataStep::Retained(_) => {}
                ReplicaMetadataStep::Complete => break,
            }
        }
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 3);
        client.finish().unwrap();
        assert!(server.receive().await.unwrap().is_none());
        drop(receiver.into_repository());
        let recovered = ResourceSession::open(
            SqliteRepository::open(&path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0xf4),
        )
        .unwrap();
        let kernel = recovered.kernel().unwrap();
        assert_eq!(kernel.retained_fact_count(), 3);
        let read = kernel
            .open_read(&pair.actors[1].caller(kernel), DOMAIN, RESOURCE, &[])
            .unwrap();
        assert_eq!(
            kernel.file_history(&read).unwrap().versions(),
            &facts.iter().map(|fact| fact.id()).collect::<Vec<_>>()
        );
        for fact in facts {
            assert_eq!(
                kernel.read_fact(&read, fact.id()).unwrap().original(),
                fact.original()
            );
            assert!(!kernel.authority(DOMAIN).unwrap().is_confirmed(fact.id()));
        }
        assert!(matches!(
            b.begin_metadata(kernel, scope, RESPONSE_BUDGET),
            Err(TransportError::Rule(RuleError::StaleGeneration))
        ));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[cfg(unix)]
struct Scratch(std::path::PathBuf);

#[cfg(unix)]
impl Scratch {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-iroh-metadata-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

#[cfg(unix)]
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[tokio::test]
async fn precise_streams_keep_individual_disclosure_without_opening_the_private_inventory() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, false);
        let private = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
        sender
            .retain_history_candidate(private.original(), &mut Entropy(0x70))
            .unwrap();
        change(
            &mut sender,
            &pair.actors[0],
            &manager,
            DomainChange::SetMember {
                user: pair.actors[1].subject.user,
                role: Some(Role::Viewer),
            },
            vec![private.id()],
            0x62,
        );
        rotate(&mut sender, &pair.actors[0], &manager, vec![], 0x63);
        let shared = file(
            sender.kernel().unwrap(),
            &pair.actors[0],
            vec![private.id()],
            2,
        );
        sender
            .retain_history_candidate(shared.original(), &mut Entropy(0x71))
            .unwrap();
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), &pair.kernels[1]],
        )
        .await;
        let opening = b
            .begin_metadata(
                &pair.kernels[1],
                inventory_scope(ResourceKind::File),
                RESPONSE_BUDGET,
            )
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_metadata());
        assert!(matches!(
            incoming.unwrap().qualify(&sender, &[]),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::NotAuthorized
            )))
        ));
        assert!(
            client
                .unwrap()
                .exchange(ReplicaMetadataRequest::Commitment)
                .await
                .is_err()
        );
        let opening = b
            .begin_metadata(
                &pair.kernels[1],
                ReplicaMetadataScope::Facts { target: target() },
                RESPONSE_BUDGET,
            )
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_metadata());
        let mut server = incoming.unwrap().qualify(&sender, &[]).unwrap();
        let mut client = client.unwrap();
        for (id, expected) in [
            (
                shared.id(),
                ReplicaMetadataResponse::Fact(Box::new(shared.original().clone())),
            ),
            (private.id(), ReplicaMetadataResponse::Unavailable),
            (
                FactId::from_object_id(ObjectId::from_bytes([0xff; 32])),
                ReplicaMetadataResponse::Unavailable,
            ),
        ] {
            let response;
            (server, client, response) =
                exchange(&sender, server, client, ReplicaMetadataRequest::Fact(id)).await;
            assert_eq!(response, expected);
        }
        // Local mode mismatch consumes this stream, not the connection.
        assert!(matches!(
            client.exchange(ReplicaMetadataRequest::Commitment).await,
            Err(TransportError::WrongProtocol)
        ));
        assert!(server.receive().await.is_err());
        assert!(
            sender
                .kernel()
                .unwrap()
                .check_device_session(a.session(), a.observation())
                .is_ok()
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
