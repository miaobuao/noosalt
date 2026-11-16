use resource_core::ControlTransition;
use resource_core::authority::DomainChange;
use resource_service::{ControlEvidence, ControlEvidenceKey};
use resource_types::seal::HistorySealIndex;

use super::*;

#[tokio::test]
async fn pending_seals_fetch_exact_resource_metadata_before_the_original_body() {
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
            change(
                &mut sender,
                &pair.actors[0],
                &manager,
                DomainChange::Seal,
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
                loop {
                    match fetch
                        .advance(
                            &mut receiver,
                            &mut received,
                            &substituted,
                            &mut Entropy(0x85),
                        )
                        .unwrap()
                    {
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
