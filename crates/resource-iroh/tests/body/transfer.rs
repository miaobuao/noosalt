use super::*;

#[cfg(unix)]
#[tokio::test]
async fn exact_full_range_and_empty_body_streams_publish_only_through_the_original_receiver() {
    use resource_core::FileReadRequest;
    use resource_repository::{FileObjectRepository, SqliteRepository};
    use resource_service::{FileReadStep, ReplicaBodyFetchStep, ReplicaBodyInput};

    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let scratch = Scratch::new();
        let path = scratch.0.join("receiver.sqlite");
        let object_path = scratch.0.join("objects");
        let (mut receiver, _) = setup(
            SqliteRepository::create(&path).unwrap(),
            &pair.actors,
            1,
            true,
        );
        let mut objects = Objects::default();
        let body = Body::new(&[b"private\0", b"\xff\x80range", b"excluded sibling"]);
        body.cache(&mut sender, &mut objects);
        let fact = body.retain(&mut sender, &pair.actors[0], vec![]);
        receiver
            .retain_history_candidate(fact.original(), &mut Entropy(0x75))
            .unwrap();
        let empty = Body::new(&[]);
        empty.cache(&mut sender, &mut objects);
        let empty_fact = empty.retain(&mut sender, &pair.actors[0], vec![fact.id()]);
        receiver
            .retain_history_candidate(empty_fact.original(), &mut Entropy(0x76))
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
        let mut received = FileObjectRepository::create(&object_path, STORE).unwrap();
        let key = index();
        let checkpoint = receiver.kernel().unwrap().control_checkpoint();
        // Range comes first: its excluded chunks must still be absent on disk.
        // The later full round reuses that authenticated cache, but the ordered
        // network stream is not allowed to turn duplicate bytes into receipts.
        for (version, selection, expected, all) in [
            (
                fact.id(),
                ReplicaBodySelection::Range(9..11),
                vec![0, 2],
                &body,
            ),
            (
                fact.id(),
                ReplicaBodySelection::Full,
                vec![0, 1, 2, 3],
                &body,
            ),
            (fact.id(), ReplicaBodySelection::Range(0..0), vec![], &body),
            (empty_fact.id(), ReplicaBodySelection::Full, vec![0], &empty),
        ] {
            let before_reads = objects.reads.get();
            let (mut server, mut client) = open(
                [&a, &b],
                &mut sender,
                &mut objects,
                &receiver,
                &key,
                scope(version, selection.clone()),
            )
            .await;
            let kernel = receiver.kernel().unwrap();
            let intake = kernel
                .open_replica_intake(b.session(), b.observation(), target())
                .unwrap();
            let intake = kernel
                .open_replica_file_intake(intake, b.observation(), version, &[])
                .unwrap();
            let mut round = receiver
                .begin_replica_body(
                    &mut received,
                    intake,
                    b.observation(),
                    &key,
                    selection.clone(),
                )
                .unwrap();
            let mut fetched = Vec::new();
            let mut wanted = loop {
                match receiver
                    .advance_replica_body(
                        &mut received,
                        b.observation(),
                        &mut round,
                        &mut Entropy(0x77),
                    )
                    .unwrap()
                {
                    ReplicaBodyFetchStep::Fetch(id) => break Some(id),
                    ReplicaBodyFetchStep::Retained(_) => {}
                    ReplicaBodyFetchStep::Complete => break None,
                }
            };
            let mut streamed = Vec::new();
            loop {
                let response;
                (server, client, response) = next(&sender, &objects, server, client).await;
                match response {
                    ReplicaBodyResponse::Object(object) => {
                        let ordinal = expected[streamed.len()];
                        assert_eq!(object.as_ref(), &all.ordered[ordinal]);
                        assert_eq!(objects.reads.get() - before_reads, streamed.len() + 1);
                        let id = object.id();
                        streamed.push(id);
                        if wanted == Some(id) {
                            assert_eq!(
                                receiver
                                    .supply_replica_body(b.observation(), &mut round, id, *object)
                                    .unwrap(),
                                ReplicaBodyInput::WaitingPublication
                            );
                            assert_ne!(
                                receiver.retention().unwrap().object_state(id),
                                resource_core::retention::ObjectState::Present
                            );
                            assert_eq!(
                                receiver
                                    .advance_replica_body(
                                        &mut received,
                                        b.observation(),
                                        &mut round,
                                        &mut Entropy(0x78)
                                    )
                                    .unwrap(),
                                ReplicaBodyFetchStep::Retained(id)
                            );
                            fetched.push(id);
                            wanted = loop {
                                match receiver
                                    .advance_replica_body(
                                        &mut received,
                                        b.observation(),
                                        &mut round,
                                        &mut Entropy(0x79),
                                    )
                                    .unwrap()
                                {
                                    ReplicaBodyFetchStep::Fetch(id) => break Some(id),
                                    ReplicaBodyFetchStep::Retained(_) => {}
                                    ReplicaBodyFetchStep::Complete => break None,
                                }
                            };
                        } else {
                            // Independently selected cache hits need no new input.
                            assert_eq!(
                                receiver.retention().unwrap().object_state(id),
                                resource_core::retention::ObjectState::Present
                            );
                        }
                    }
                    ReplicaBodyResponse::Complete => break,
                }
            }
            assert_eq!(
                streamed,
                expected
                    .iter()
                    .map(|n| all.ordered[*n].id())
                    .collect::<Vec<_>>()
            );
            assert_eq!(objects.reads.get() - before_reads, expected.len());
            assert!(wanted.is_none());
            assert_eq!(
                receiver
                    .advance_replica_body(
                        &mut received,
                        b.observation(),
                        &mut round,
                        &mut Entropy(0x7a)
                    )
                    .unwrap(),
                ReplicaBodyFetchStep::Complete
            );
            receiver
                .finish_replica_body_fetch(&received, b.observation(), round)
                .unwrap();
            if selection == ReplicaBodySelection::Range(9..11) {
                assert_eq!(fetched.len(), 2);
                for ordinal in [1, 3] {
                    assert!(received.read(body.ordered[ordinal].id()).unwrap().is_none());
                }
            }
            client.finish().unwrap();
            assert!(server.receive().await.unwrap().is_none());
            assert_eq!(
                sender.plan_collection(&all.ids()).unwrap().objects().len(),
                all.ordered.len()
            );
        }
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        assert_eq!(receiver.kernel().unwrap().control_checkpoint(), checkpoint);
        drop(receiver.into_repository());
        drop(received);
        let mut receiver = ResourceSession::open(
            SqliteRepository::open(&path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x80),
        )
        .unwrap();
        let mut received = FileObjectRepository::open(&object_path).unwrap();
        let caller = pair.actors[1].caller(receiver.kernel().unwrap());
        let expected = b"private\0\xff\x80rangeexcluded sibling";
        let mut stream = receiver
            .open_file_range(
                &mut received,
                &caller,
                FileReadRequest {
                    target: target(),
                    version: fact.id(),
                    proofs: &[],
                },
                &key,
                0..expected.len() as u64,
            )
            .unwrap();
        let mut plaintext = Vec::new();
        loop {
            match receiver
                .read_file_range(&received, &caller, &mut stream)
                .unwrap()
            {
                FileReadStep::Progress(_) => {}
                FileReadStep::Fragment(fragment) => {
                    plaintext.extend_from_slice(fragment.as_bytes())
                }
                FileReadStep::Complete => break,
            }
        }
        assert_eq!(plaintext, expected);
        receiver
            .finish_file_range(&received, &caller, stream)
            .unwrap();
        for object in body.ordered.iter().chain(&empty.ordered) {
            assert_eq!(received.read(object.id()).unwrap().as_ref(), Some(object));
        }
        assert_eq!(
            receiver
                .plan_collection(&body.ids())
                .unwrap()
                .objects()
                .len(),
            body.ordered.len()
        );
        assert!(matches!(
            b.begin_body(
                receiver.kernel().unwrap(),
                scope(fact.id(), ReplicaBodySelection::Full),
                RESPONSE_BUDGET
            ),
            Err(TransportError::Rule(RuleError::StaleGeneration))
        ));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn metadata_and_body_share_one_dispatcher_without_changing_the_pinned_file() {
    use resource_types::replication::{
        ReplicaMetadataRequest, ReplicaMetadataResponse, ReplicaMetadataScope,
    };

    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let first = Body::new(&[b"old exact bytes"]);
        first.cache(&mut sender, &mut objects);
        let fact = first.retain(&mut sender, &pair.actors[0], vec![]);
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
        let body = b
            .begin_body(
                receiver.kernel().unwrap(),
                scope(fact.id(), ReplicaBodySelection::Full),
                RESPONSE_BUDGET,
            )
            .unwrap();
        let metadata = b
            .begin_metadata(
                receiver.kernel().unwrap(),
                ReplicaMetadataScope::Facts { target: target() },
                RESPONSE_BUDGET,
            )
            .unwrap();
        let ((body, metadata_client), (one, two)) = tokio::join!(
            async { tokio::join!(body.open(), metadata.open()) },
            async {
                (
                    a.accept_resource().await.unwrap(),
                    a.accept_resource().await.unwrap(),
                )
            }
        );
        let (incoming, metadata) = match (one, two) {
            (ResourceIncoming::Body(body), ResourceIncoming::Metadata(metadata))
            | (ResourceIncoming::Metadata(metadata), ResourceIncoming::Body(body)) => {
                (body, metadata)
            }
            _ => panic!("dispatcher lost a stream mode"),
        };
        let mut server = incoming
            .qualify(&mut sender, &mut objects, &key, &[])
            .unwrap();
        let metadata = metadata.qualify(&sender, &[]).unwrap();
        let second = Body::new(&[b"ordinary new version"]);
        second.cache(&mut sender, &mut objects);
        let newer = second.retain(&mut sender, &pair.actors[0], vec![fact.id()]);
        let (metadata_server, metadata_result) = tokio::join!(
            async {
                let mut reply = metadata
                    .receive()
                    .await
                    .unwrap()
                    .unwrap()
                    .prepare_reply(&sender)
                    .unwrap();
                poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap()
            },
            metadata_client
                .unwrap()
                .exchange(ReplicaMetadataRequest::Fact(newer.id()))
        );
        let (metadata_client, response) = metadata_result.unwrap();
        assert_eq!(
            response,
            ReplicaMetadataResponse::Fact(Box::new(newer.original().clone()))
        );
        let mut client = body.unwrap();
        for object in &first.ordered {
            let response;
            (server, client, response) = next(&sender, &objects, server, client).await;
            assert_eq!(
                response,
                ReplicaBodyResponse::Object(Box::new(object.clone()))
            );
        }
        let response;
        (server, client, response) = next(&sender, &objects, server, client).await;
        assert_eq!(response, ReplicaBodyResponse::Complete);
        metadata_client.finish().unwrap();
        client.finish().unwrap();
        assert!(metadata_server.receive().await.unwrap().is_none());
        assert!(server.receive().await.unwrap().is_none());
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
