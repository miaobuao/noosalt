use peer_transport::{MetadataFetchProgress, ResourceSealFetchProgress};
use peer_workflows::{ControlEvidence, ControlEvidenceKey};
use protocol_types::replication::ReplicaMetadataScope;
use replica_kernel::ControlTransition;

use super::*;

fn observe(sender: &Session, receiver: &mut Session, control: DomainControlId) {
    let ControlEvidence::DomainControl(record) = sender
        .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, control))
        .unwrap()
        .unwrap()
    else {
        panic!("expected domain proposal");
    };
    receiver
        .apply_control(ControlTransition::ObserveDomain(record), &mut Entropy(0x80))
        .unwrap();
}

#[tokio::test]
async fn local_plan_fetches_every_boundary_then_uses_the_original_metadata_receiver() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let base = head(&receiver);
        let mut controls = Vec::new();
        let mut facts = Vec::new();
        // The middle seal contains a different resource. Its authenticated
        // absence for our target remains mandatory in the full signed path.
        for index in 0..3 {
            let mut fact = file(
                sender.kernel().unwrap(),
                &pair.actors[0],
                if index == 1 {
                    vec![]
                } else {
                    facts.last().copied().into_iter().collect()
                },
                1 + index,
            );
            if index == 1 {
                let kernel = sender.kernel().unwrap();
                let mut body = fact.body().clone();
                body.resource = ResourceId::from_bytes([0xee; 32]);
                fact = replica_kernel::files::OpenedResourceFact::seal(
                    body.clone(),
                    kernel
                        .historical_phase_secret_source(DOMAIN, body.policy)
                        .unwrap(),
                    &kernel
                        .open_current_phase_secret(
                            &pair.actors[0].caller(kernel),
                            DOMAIN,
                            &pair.actors[0].receiving,
                        )
                        .unwrap(),
                    &pair.actors[0].device,
                    &mut Entropy(0x76),
                )
                .unwrap();
            } else {
                facts.push(fact.id());
            }
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                .unwrap();
            change(
                &mut sender,
                &pair.actors[0],
                &manager,
                DomainChange::Seal,
                vec![fact.id()],
                0x72 + index,
            );
            let control = head(&sender);
            observe(&sender, &mut receiver, control);
            controls.push(control);
        }
        let through = *controls.last().unwrap();
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;
        // A ready local boundary needs no stream, and completion is idempotent.
        let mut ready = b
            .begin_resource_seal_fetch(receiver.kernel().unwrap(), target(), base, RESPONSE_BUDGET)
            .unwrap();
        assert_eq!(
            ready.advance(&receiver).unwrap(),
            ResourceSealFetchProgress::Complete
        );
        assert_eq!(
            ready.advance(&receiver).unwrap(),
            ResourceSealFetchProgress::Complete
        );
        assert!(ready.finish(&receiver).unwrap().is_empty());
        let mut fetch = b
            .begin_resource_seal_fetch(
                receiver.kernel().unwrap(),
                target(),
                through,
                RESPONSE_BUDGET,
            )
            .unwrap();
        assert_eq!(fetch.target(), target());
        assert_eq!(fetch.through(), through);
        for control in &controls {
            let scope = ReplicaResourceSealScope {
                target: target(),
                control: *control,
            };
            assert_eq!(
                fetch.advance(&receiver).unwrap(),
                ResourceSealFetchProgress::NeedsNetwork(scope)
            );
            assert_eq!(
                fetch.advance(&receiver).unwrap(),
                ResourceSealFetchProgress::NeedsNetwork(scope)
            );
            let (result, ()) = tokio::join!(fetch.exchange(), async {
                let ReplicaIncoming::ResourceSeal(incoming) = a.accept_replica().await.unwrap()
                else {
                    panic!("wrong stream");
                };
                assert_eq!(incoming.scope(), scope);
                let mut reply = incoming
                    .receive()
                    .await
                    .unwrap()
                    .prepare_reply(&sender, &[])
                    .unwrap();
                poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
            });
            fetch = result.unwrap();
            assert_eq!(
                fetch.advance(&receiver).unwrap(),
                ResourceSealFetchProgress::Authenticated(*control)
            );
            assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        }
        assert_eq!(
            fetch.advance(&receiver).unwrap(),
            ResourceSealFetchProgress::Complete
        );
        let proofs = fetch.finish(&receiver).unwrap();
        assert_eq!(
            proofs.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            controls
        );
        assert!(proofs[1].1.facts.as_slice().is_empty());
        let missing = receiver
            .kernel()
            .unwrap()
            .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert_eq!(missing, CanonicalSet::new(facts.clone()));
        assert!(
            receiver
                .kernel()
                .unwrap()
                .open_replica_view(b.session(), b.observation(), target(), &proofs)
                .is_err()
        );
        let opening = b
            .begin_metadata(
                receiver.kernel().unwrap(),
                ReplicaMetadataScope::Facts { target: target() },
                RESPONSE_BUDGET,
            )
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::Metadata(incoming) = incoming.unwrap() else {
            panic!("wrong stream");
        };
        let mut server = incoming.qualify(&sender, &[]).unwrap();
        let mut metadata = client.unwrap().begin_fetch(&receiver, &missing).unwrap();
        let ((), ()) = tokio::join!(
            async {
                while let Some(request) = server.receive().await.unwrap() {
                    let mut reply = request.prepare_reply(&sender).unwrap();
                    server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                }
            },
            async {
                loop {
                    match metadata.advance(&mut receiver, &mut Entropy(0x83)).unwrap() {
                        MetadataFetchProgress::NeedsNetwork(_) => {
                            metadata = metadata.exchange().await.unwrap()
                        }
                        MetadataFetchProgress::Complete => break,
                        MetadataFetchProgress::Unavailable(id) => panic!("source lost {id:?}"),
                        _ => {}
                    }
                }
                metadata.finish(&receiver).unwrap();
            }
        );
        assert_eq!(
            receiver.kernel().unwrap().retained_fact_count(),
            u64::try_from(facts.len()).unwrap()
        );
        receiver
            .retain_resource_seal_chain(DOMAIN, RESOURCE, &proofs, &[], &mut NoEntropy)
            .unwrap();
        receiver
            .kernel()
            .unwrap()
            .open_replica_view(b.session(), b.observation(), target(), &proofs)
            .unwrap();
        // Resource-local validation never finishes these domain-wide boundaries.
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .seal_boundary_plan(through)
                .unwrap()
                .controls(),
            controls
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn forged_buffered_proof_cannot_be_skipped_or_replaced_by_retry() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut receiver, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut sender, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let fact = file(sender.kernel().unwrap(), &pair.actors[0], vec![], 1);
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
        change(
            &mut sender,
            &pair.actors[0],
            &manager,
            DomainChange::Seal,
            vec![fact.id()],
            0x72,
        );
        let through = head(&sender);
        observe(&sender, &mut receiver, through);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
        assert!(
            link.begin_resource_seal_fetch(
                receiver.kernel().unwrap(),
                target(),
                through,
                RESPONSE_BUDGET
            )
            .unwrap()
            .finish(&receiver)
            .is_err()
        );
        assert!(
            link.begin_resource_seal_fetch(
                receiver.kernel().unwrap(),
                target(),
                through,
                RESPONSE_BUDGET
            )
            .unwrap()
            .exchange()
            .await
            .is_err()
        );
        let mut fetch = link
            .begin_resource_seal_fetch(
                receiver.kernel().unwrap(),
                target(),
                through,
                RESPONSE_BUDGET,
            )
            .unwrap();
        assert!(matches!(
            fetch.advance(&receiver).unwrap(),
            ResourceSealFetchProgress::NeedsNetwork(_)
        ));
        let (result, ()) = tokio::join!(fetch.exchange(), async {
            let (mut send, mut recv) = raw.accept_bi().await.unwrap();
            raw_read(&mut recv, ReplicaStreamScope::MAX_ENCODED_LEN).await;
            assert_eq!(recv.read_chunk(1).await.unwrap(), None);
            raw_write(
                &mut send,
                &HistorySealIndex::empty(DOMAIN)
                    .prove(RESOURCE)
                    .to_canonical_bytes(),
            )
            .await;
            send.finish().unwrap();
        });
        let mut fetch = result.unwrap();
        for _ in 0..2 {
            assert!(fetch.advance(&receiver).is_err());
        }
        assert!(fetch.finish(&receiver).is_err());
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        pair.endpoint.close().await;
        watcher.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn proof_waits_and_buffered_responses_keep_the_original_intake_lifetime() {
    deadline(async {
        use std::sync::Arc;
        // Exercise waits for all three invalidators and buffered proofs across
        // authority/storage changes. Each case starts with an independent intake.
        for (buffered, cause) in [(false, 0), (false, 1), (false, 2), (true, 0), (true, 2)] {
            let pair = Pair::new().await;
            let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
            let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
            change(
                &mut sender,
                &pair.actors[0],
                &manager,
                DomainChange::SetMember {
                    user: pair.actors[1].subject.user,
                    role: Some(Role::Editor),
                },
                vec![],
                0x72,
            );
            let through = head(&sender);
            observe(&sender, &mut receiver, through);
            let [(a, wa), (b, wb)] = pair.connect().await;
            let wa = tokio::spawn(wa);
            let wb = tokio::spawn(wb);
            let [a, b] = authenticate(
                [a, b],
                &pair.actors,
                [sender.kernel().unwrap(), receiver.kernel().unwrap()],
            )
            .await;
            let mut fetch = b
                .begin_resource_seal_fetch(
                    receiver.kernel().unwrap(),
                    target(),
                    through,
                    RESPONSE_BUDGET,
                )
                .unwrap();
            assert!(matches!(
                fetch.advance(&receiver).unwrap(),
                ResourceSealFetchProgress::NeedsNetwork(_)
            ));
            let mut exchange = Box::pin(fetch.exchange());
            let (request, ()) = tokio::join!(
                async {
                    let ReplicaIncoming::ResourceSeal(incoming) = a.accept_replica().await.unwrap()
                    else {
                        panic!("wrong stream");
                    };
                    incoming.receive().await.unwrap()
                },
                poll_fn(|cx| {
                    assert!(exchange.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
            );
            let invalidate = |sender: &mut Session, receiver: &mut Session| match cause {
                0 => receiver.lock().unwrap(),
                1 => drop(b.observation().close_on_drop()),
                2 => {
                    change(
                        sender,
                        &pair.actors[0],
                        &manager,
                        DomainChange::SetMember {
                            user: pair.actors[1].subject.user,
                            role: Some(Role::Viewer),
                        },
                        vec![],
                        0x73,
                    );
                    observe(sender, receiver, head(sender));
                }
                _ => unreachable!(),
            };
            if buffered {
                let mut reply = request.prepare_reply(&sender, &[]).unwrap();
                let (result, sent) =
                    tokio::join!(exchange, poll_fn(|cx| reply.poll_send(&sender, cx)));
                sent.unwrap();
                let mut fetch = result.unwrap();
                invalidate(&mut sender, &mut receiver);
                assert!(fetch.advance(&receiver).is_err());
                if cause == 0 {
                    receiver
                        .unlock(pair.actors[1].subject, &pair.actors[1].device)
                        .unwrap();
                    assert!(fetch.advance(&receiver).is_err());
                }
            } else {
                let wakes = Arc::<Wakes>::default();
                let waker = Waker::from(wakes.clone());
                assert!(
                    exchange
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                let before = wakes.count();
                invalidate(&mut sender, &mut receiver);
                assert!(wakes.count() > before);
                assert!(exchange.await.is_err());
                drop(request);
            }
            drop((a, b));
            wa.await.unwrap();
            wb.await.unwrap();
        }
    })
    .await;
}
