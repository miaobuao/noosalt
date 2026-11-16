use resource_core::ControlTransition;
use resource_service::{ControlEvidence, ControlEvidenceKey};
use resource_types::seal::HistorySealIndex;

use super::*;

#[tokio::test]
async fn pending_seals_resume_missing_ancestor_material_before_the_original_body() {
    deadline(async {
        let pair = Pair::new().await;
        let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 1, true);
        let mut objects = Objects::default();
        let mut received = Objects::default();
        let body = Body::new(&[b"selected", b"outside"]);
        body.cache(&mut sender, &mut objects);
        let root = body.retain(&mut sender, &pair.actors[0], vec![]);
        let handle = local(&receiver, &pair.actors[1]);
        let scope = scope(root.id(), ReplicaBodySelection::Range(0..1));
        request(&mut receiver, &handle, FETCH, &scope);
        let mut controls = Vec::new();
        let mut facts = vec![root.id()];
        for nonce in 0..2 {
            if nonce == 1 {
                // This sealed descendant is outside the requested version's
                // ancestry. Fetching just the wish seed cannot validate it.
                facts.push(
                    body.retain(&mut sender, &pair.actors[0], vec![root.id()])
                        .id(),
                );
            }
            rotate(
                &mut sender,
                &pair.actors[0],
                &manager,
                vec![*facts.last().unwrap()],
                0x81 + nonce,
            );
            let control = sender
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap();
            let ControlEvidence::DomainControl(record) = sender
                .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, control))
                .unwrap()
                .unwrap()
            else {
                panic!("expected control");
            };
            receiver
                .apply_control(ControlTransition::ObserveDomain(record), &mut Entropy(0x84))
                .unwrap();
            controls.push(control);
        }
        // Receiving the newest envelope does not supply the intermediate
        // phase needed to validate the extra sealed descendant.
        receiver
            .cache_current_phase_material(
                &pair.actors[1].caller(receiver.kernel().unwrap()),
                DOMAIN,
                &pair.actors[1].receiving,
                &mut Entropy(0x88),
            )
            .unwrap();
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
        let cancelled = FileFetchId::from_bytes([0x95; 32]);
        request(&mut receiver, &handle, cancelled, &scope);
        let mut abandoned = b
            .begin_file_fetch(&receiver, &handle, cancelled, &key, RESPONSE_BUDGET)
            .unwrap();
        assert_eq!(
            abandoned
                .advance(&mut receiver, &mut received, &[], &mut NoEntropy)
                .unwrap(),
            FileFetchProgress::NeedsNetwork
        );
        let (result, ()) = tokio::join!(abandoned.exchange(), async {
            let ReplicaIncoming::ResourceSeal(incoming) = a.accept_replica().await.unwrap() else {
                panic!("expected seal stream");
            };
            let mut reply = incoming
                .receive()
                .await
                .unwrap()
                .prepare_reply(&sender, &[])
                .unwrap();
            poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
        });
        let mut abandoned = result.unwrap();
        receiver
            .cancel_file_fetch(&handle, cancelled, &mut Entropy(0x87))
            .unwrap();
        assert!(matches!(
            abandoned.pending_phase_material_policy(&receiver),
            Err(TransportError::Service(IntentError::InvalidFileFetch))
        ));
        assert!(matches!(
            abandoned.advance(&mut receiver, &mut received, &[], &mut NoEntropy),
            Err(TransportError::Service(
                resource_service::IntentError::InvalidFileFetch
            ))
        ));
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
        assert_eq!(
            (
                received.recoveries,
                received.reads.get(),
                received.bytes.len()
            ),
            (0, 0, 0)
        );
        drop(abandoned);
        // Auto-fetched proofs stay fixed even if the caller supplies unrelated
        // proof data at later handoffs through the older optional-proof API.
        let substituted = vec![(controls[0], HistorySealIndex::empty(DOMAIN).prove(RESOURCE))];
        let mut fetch = b
            .begin_file_fetch(&receiver, &handle, FETCH, &key, RESPONSE_BUDGET)
            .unwrap();
        let ((), status) = tokio::join!(
            async {
                for control in &controls {
                    let ReplicaIncoming::ResourceSeal(incoming) = a.accept_replica().await.unwrap()
                    else {
                        panic!("proofs must precede metadata");
                    };
                    assert_eq!(incoming.scope().control, *control);
                    let mut reply = incoming
                        .receive()
                        .await
                        .unwrap()
                        .prepare_reply(&sender, &[])
                        .unwrap();
                    poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                }
                let ReplicaIncoming::Metadata(incoming) = a.accept_replica().await.unwrap() else {
                    panic!("expected metadata after proofs");
                };
                serve_metadata(incoming.qualify(&sender, &[]).unwrap(), &sender).await;
                let incoming = accept_body(&a).await.unwrap();
                assert_eq!(incoming.scope(), &scope);
                let server = incoming
                    .qualify(&mut sender, &mut objects, &key, &[])
                    .unwrap();
                serve(server, &sender, &objects).await;
            },
            async {
                let mut received_material = false;
                assert_eq!(
                    fetch.pending_phase_material_policy(&receiver).unwrap(),
                    None
                );
                loop {
                    let result = fetch.advance(
                        &mut receiver,
                        &mut received,
                        &substituted,
                        &mut Entropy(0x85),
                    );
                    if matches!(
                        result,
                        Err(TransportError::Service(IntentError::UnknownPhaseSecret))
                    ) {
                        assert!(!received_material);
                        assert_eq!(
                            receiver.file_fetch_status(&handle, FETCH).unwrap().phase,
                            FileFetchPhase::Pending
                        );
                        assert_eq!(
                            (
                                received.recoveries,
                                received.reads.get(),
                                received.bytes.len()
                            ),
                            (0, 0, 0)
                        );
                        let policy = fetch
                            .pending_phase_material_policy(&receiver)
                            .unwrap()
                            .unwrap();
                        assert_eq!(policy, controls[0]);
                        // A repeated local attempt keeps the exact buffered reply;
                        // it neither requests bytes again nor consumes entropy.
                        assert!(matches!(
                            fetch.advance(
                                &mut receiver,
                                &mut received,
                                &substituted,
                                &mut NoEntropy
                            ),
                            Err(TransportError::Service(IntentError::UnknownPhaseSecret))
                        ));
                        assert_eq!(
                            fetch.pending_phase_material_policy(&receiver).unwrap(),
                            Some(policy)
                        );
                        receiver
                            .cache_phase_material_at(
                                &pair.actors[1].caller(receiver.kernel().unwrap()),
                                DOMAIN,
                                policy,
                                &pair.actors[1].receiving,
                                &mut Entropy(0x89),
                            )
                            .unwrap();
                        received_material = true;
                        continue;
                    }
                    match result.unwrap() {
                        FileFetchProgress::NeedsNetwork => fetch = fetch.exchange().await.unwrap(),
                        FileFetchProgress::WaitingForShared => {
                            fetch = fetch.wait_for_shared().await.unwrap()
                        }
                        FileFetchProgress::Complete => break,
                        FileFetchProgress::Metadata(MetadataFetchProgress::Unavailable(id)) => {
                            panic!("missing {id:?}")
                        }
                        _ => {}
                    }
                }
                assert!(received_material);
                assert_eq!(
                    fetch.pending_phase_material_policy(&receiver).unwrap(),
                    None
                );
                fetch
                    .finish(&mut receiver, &received, &mut Entropy(0x86))
                    .unwrap()
            }
        );
        assert_eq!(status.phase, FileFetchPhase::Acquired);
        assert_eq!(status.intent.version, root.id());
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        assert_eq!(received.bytes.len(), 2);
        assert!(!received.bytes.contains_key(&body.ordered[2].id()));
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .seal_boundary_plan(*controls.last().unwrap())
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
