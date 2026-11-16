use super::*;

#[tokio::test]
async fn exact_seals_disclose_only_eligible_leaves_and_receipt_accepts_nothing() {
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
        let private_boundary = head(&sender);
        rotate(&mut sender, &pair.actors[0], &manager, vec![], 0x63);
        let empty_boundary = head(&sender);
        let shared = file(
            sender.kernel().unwrap(),
            &pair.actors[0],
            vec![private.id()],
            2,
        );
        sender
            .retain_history_candidate(shared.original(), &mut Entropy(0x71))
            .unwrap();
        change(
            &mut sender,
            &pair.actors[0],
            &manager,
            DomainChange::Seal,
            vec![shared.id()],
            0x64,
        );
        let shared_boundary = head(&sender);
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), &pair.kernels[1]],
        )
        .await;
        for control in [
            private_boundary,
            DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
        ] {
            let (reply, client) = open(
                [&a, &b],
                &sender,
                &pair.kernels[1],
                ReplicaResourceSealScope {
                    target: target(),
                    control,
                },
            )
            .await;
            assert!(matches!(
                reply,
                Err(TransportError::Service(IntentError::Rule(
                    RuleError::NotAuthorized
                )))
            ));
            assert!(client.receive().await.is_err());
        }
        let (reply, client) = open(
            [&a, &b],
            &sender,
            &pair.kernels[1],
            ReplicaResourceSealScope {
                target: target(),
                control: shared_boundary,
            },
        )
        .await;
        drop(reply.unwrap());
        assert!(client.receive().await.is_err());
        let unknown = ResourceRef {
            resource: ResourceId::from_bytes([0xee; 32]),
            ..target()
        };
        for (control, target, ids) in [
            (shared_boundary, target(), vec![shared.id()]),
            (empty_boundary, target(), vec![]),
            (shared_boundary, unknown, vec![]),
        ] {
            let (reply, client) = open(
                [&a, &b],
                &sender,
                &pair.kernels[1],
                ReplicaResourceSealScope { target, control },
            )
            .await;
            let mut reply = reply.unwrap();
            let (sent, received) =
                tokio::join!(poll_fn(|cx| reply.poll_send(&sender, cx)), client.receive());
            sent.unwrap();
            let proof = received.unwrap();
            assert_eq!(proof.resource, target.resource);
            assert_eq!(proof.facts, CanonicalSet::new(ids));
            proof
                .verify(
                    DOMAIN,
                    sender
                        .local_history_seal_index(DOMAIN, control)
                        .unwrap()
                        .unwrap()
                        .commitment(),
                )
                .unwrap();
            assert!(matches!(
                reply.poll_send(&sender, &mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(TransportError::Finished))
            ));
        }
        assert_eq!(pair.kernels[1].retained_fact_count(), 0);
        sender
            .kernel()
            .unwrap()
            .check_device_session(a.session(), a.observation())
            .unwrap();
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
