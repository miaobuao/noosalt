use super::*;

#[cfg(unix)]
#[tokio::test]
async fn real_metadata_reconciliation_driver_recovers_from_the_original_sqlite_journal() {
    use resource_repository::SqliteRepository;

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
        for round in 0..3 {
            let opening = b
                .begin_metadata(receiver.kernel().unwrap(), scope, RESPONSE_BUDGET)
                .unwrap();
            let (client, incoming) = tokio::join!(opening.open(), accept_metadata(&a));
            let server = incoming.unwrap().qualify(&sender, &[]).unwrap();
            if round == 0 {
                // Ordinary arrival must not enlarge the already-pinned source.
                let late = file(
                    sender.kernel().unwrap(),
                    &pair.actors[0],
                    vec![facts[2].id()],
                    4,
                );
                sender
                    .retain_history_candidate(late.original(), &mut Entropy(0x73))
                    .unwrap();
                facts.push(late);
            }
            let fetch = client.unwrap().begin_reconcile(&receiver, &[]).unwrap();
            let ((), commands) = tokio::join!(
                super::fetch::serve(server, &sender),
                super::fetch::drive(fetch, &mut receiver),
            );
            assert_eq!(commands.first(), Some(&ReplicaMetadataRequest::Commitment));
            assert_eq!(
                commands
                    .iter()
                    .filter(|command| matches!(command, ReplicaMetadataRequest::Fact(_)))
                    .count(),
                [3, 1, 0][round]
            );
            if round == 2 {
                assert_eq!(commands, vec![ReplicaMetadataRequest::Commitment]);
            }
            assert_eq!(
                receiver.kernel().unwrap().retained_fact_count(),
                if round == 0 { 3 } else { 4 }
            );
        }
        drop(receiver.into_repository());
        let recovered = ResourceSession::open(
            SqliteRepository::open(&path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0xf4),
        )
        .unwrap();
        let kernel = recovered.kernel().unwrap();
        assert_eq!(kernel.retained_fact_count(), 4);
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
        let (client, incoming) = tokio::join!(opening.open(), accept_metadata(&a));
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
        let (client, incoming) = tokio::join!(opening.open(), accept_metadata(&a));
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
