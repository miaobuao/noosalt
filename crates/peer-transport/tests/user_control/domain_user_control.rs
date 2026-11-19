use std::future::poll_fn;
use std::pin::pin;
use std::task::{Context, Waker};

use local_repository::SqliteRepository;
use peer_transport::{
    DeviceConnection, DomainUserControlFetch, DomainUserControlFetchProgress,
    DomainUserControlServer, ReplicaIncoming, TransportError,
};
use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{DeviceSigningKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::replication::ReplicaDomainUserControlRequest;
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceRef, DomainControlId, EndpointId, IntentNonce,
    UserControlId, UserId,
};
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use replica_kernel::replication::ReplicaDomainUserControlResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{
    Appointment, ControlRecord, ControlStatus, ControlTransition, Request, RuleError, SignedRequest,
};

use super::*;

fn enrollment_record(
    actor: &Actor,
    predecessor: UserControlId,
    seed: u8,
) -> ControlRecord<DeviceChanges> {
    let key = DeviceSigningKey::generate(&mut Entropy(seed)).unwrap();
    ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(actor.subject.user),
                predecessor,
                term: 0,
                requester: DeviceRef {
                    subject: actor.subject,
                    control: predecessor,
                },
                nonce: IntentNonce::from_bytes([seed; 32]),
                action: DeviceChanges {
                    enroll: vec![
                        DeviceRegistration::sign(
                            actor.subject.user,
                            EndpointId::from_bytes([seed; 32]),
                            [seed; 32],
                            &key,
                        )
                        .unwrap(),
                    ],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
            },
            &actor.device,
        )
        .unwrap(),
        DeviceRef {
            subject: actor.subject,
            control: predecessor,
        },
        &actor.manager,
    )
    .unwrap()
}

async fn serve_domain_user_control_loop<R: Repository>(
    session: &ResourceSession<R>,
    mut server: DomainUserControlServer<'_>,
) -> Result<(), TransportError> {
    while let Some(request) = server.receive().await? {
        let mut reply = request.prepare_reply(session)?;
        server = poll_fn(|cx| reply.poll_send(session, cx)).await?;
    }
    Ok(())
}

async fn open_domain_user_control_fetch<'c, R: Repository>(
    server_link: &'c DeviceConnection,
    client_link: &'c DeviceConnection,
    server: &ResourceSession<impl Repository>,
    client: &ResourceSession<R>,
    domain: AccessDomainId,
    user: UserId,
) -> (DomainUserControlServer<'c>, DomainUserControlFetch<'c>) {
    let opening = client_link
        .begin_domain_user_control(client.kernel().unwrap(), domain, user, BUDGET)
        .unwrap();
    let (dc, incoming) = tokio::join!(opening.open(), server_link.accept_replica());
    let ReplicaIncoming::DomainUserControl(incoming) = incoming.unwrap() else {
        panic!("wrong stream kind")
    };
    assert_eq!(incoming.domain(), domain);
    assert_eq!(incoming.user(), user);
    let srv = incoming.qualify(server).unwrap();
    let fetch = dc.unwrap().begin_reconcile(client).unwrap();
    (srv, fetch)
}

async fn run_domain_user_control_fetch<'c, R: Repository>(
    session: &mut ResourceSession<R>,
    mut fetch: DomainUserControlFetch<'c>,
    mut entropy: Entropy,
) -> Vec<DomainUserControlFetchProgress> {
    let mut events = Vec::new();
    loop {
        match fetch.advance(session, &mut entropy).unwrap() {
            DomainUserControlFetchProgress::NeedsNetwork(req) => {
                events.push(DomainUserControlFetchProgress::NeedsNetwork(req));
                fetch = fetch.exchange().await.unwrap();
            }
            step @ DomainUserControlFetchProgress::Complete => {
                events.push(step);
                fetch.finish(session).unwrap();
                return events;
            }
            step @ (DomainUserControlFetchProgress::HeadsUnavailable
            | DomainUserControlFetchProgress::Unavailable(_)) => {
                panic!("unexpected unavailable step: {step:?}");
            }
            step => events.push(step),
        }
    }
}

trait IntoProposalExt {
    fn into_proposal_stub(
        self,
        seal: protocol_types::seal::HistorySeal,
    ) -> replica_kernel::authority::DomainProposal;
}

impl IntoProposalExt for DomainChange {
    fn into_proposal_stub(
        self,
        seal: protocol_types::seal::HistorySeal,
    ) -> replica_kernel::authority::DomainProposal {
        replica_kernel::authority::DomainProposal { change: self, seal }
    }
}

#[tokio::test]
async fn admitted_reader_reconciles_foreign_forked_and_removed_domain_participants_over_udp_and_sqlite()
 {
    deadline(async {
        let pair = Pair::new().await;
        let carol = Actor::new(50, EndpointId::from_bytes([0x50; 32]));
        let dave = Actor::new(70, EndpointId::from_bytes([0x70; 32]));
        let erin = Actor::new(90, EndpointId::from_bytes([0x90; 32]));

        let (mut sender, mgr) = setup(TestRepository::default(), &pair.actors, 0, true);
        for actor in [&carol, &dave] {
            sender
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(actor.genesis.clone()),
                        expected_user: actor.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x41),
                )
                .unwrap();
        }
        // Admit Carol and Dave (then seal Dave's removal) in sender's Domain.
        for (user, role, seed) in [
            (carol.subject.user, Some(Role::Editor), 0x42),
            (dave.subject.user, Some(Role::Editor), 0x43),
            (dave.subject.user, None, 0x44),
        ] {
            let kernel = sender.kernel().unwrap();
            let authority = kernel.authority(DOMAIN).unwrap();
            let evidence = kernel
                .history_seal_index(DOMAIN, &CanonicalSet::new(vec![]))
                .unwrap();
            let record = ControlRecord::sign(
                SignedRequest::sign(
                    Request {
                        scope: ControlScope::Domain(DOMAIN),
                        predecessor: authority.current_control().unwrap(),
                        term: authority.manager().unwrap().term,
                        requester: reference(kernel, &pair.actors[0]),
                        nonce: IntentNonce::from_bytes([seed; 32]),
                        action: DomainChange::SetMember { user, role }
                            .into_proposal_stub(evidence.commitment()),
                    },
                    &pair.actors[0].device,
                )
                .unwrap(),
                reference(kernel, &pair.actors[0]),
                &mgr,
            )
            .unwrap();
            let id = DomainControlId::from_object_id(record.object_id());
            sender
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(record)),
                    &mut Entropy(seed),
                )
                .unwrap();
            sender
                .finish_domain(DOMAIN, id, &evidence, &mut Entropy(seed + 1))
                .unwrap();
        }

        // Build Carol's forked user-control DAG + recovery merge + Dave post-genesis update.
        let c1 = enrollment_record(&carol, carol.genesis.id(), 0x51);
        let c1_id = UserControlId::from_object_id(c1.object_id());
        let c2 = enrollment_record(&carol, carol.genesis.id(), 0x52);
        let c2_id = UserControlId::from_object_id(c2.object_id());
        let c_mgr = ManagementSigningKey::generate(
            ControlScope::User(carol.subject.user),
            &mut Entropy(0x53),
        )
        .unwrap();
        let c_rec = UserRecovery::sign(
            CanonicalSet::new(vec![c1_id, c2_id]),
            c1_id,
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, carol.subject, &c_mgr).unwrap()),
            },
            IntentNonce::from_bytes([0x54; 32]),
            &carol.root,
        )
        .unwrap();
        let c_rec_id = c_rec.id();
        let d1 = enrollment_record(&dave, dave.genesis.id(), 0x55);
        let d1_id = UserControlId::from_object_id(d1.object_id());
        for tr in [
            ControlTransition::ObserveUser(Box::new(c1)),
            ControlTransition::ObserveUser(Box::new(c2)),
            ControlTransition::RecoverUser(Box::new(c_rec)),
            ControlTransition::ObserveUser(Box::new(d1)),
        ] {
            sender.apply_control(tr, &mut Entropy(0x56)).unwrap();
        }

        // Receiver backs onto real SQLite and only knows Alice and Bob (Carol & Dave unknown!).
        let scratch = Scratch::new();
        let db_path = scratch.0.join("receiver.sqlite");
        let mut receiver = ResourceSession::create(
            SqliteRepository::create(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x60),
        )
        .unwrap();
        for actor in &pair.actors {
            receiver
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(actor.genesis.clone()),
                        expected_user: actor.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut Entropy(0x61),
                )
                .unwrap();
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

        // 1. Reconcile unknown foreign co-member Carol (diamond fork -> UserRecovery).
        let (srv_c, fetch_c) =
            open_domain_user_control_fetch(&a, &b, &sender, &receiver, DOMAIN, carol.subject.user)
                .await;
        let (srv_res, events_c) = tokio::join!(
            serve_domain_user_control_loop(&sender, srv_c),
            run_domain_user_control_fetch(&mut receiver, fetch_c, Entropy(0x62))
        );
        srv_res.unwrap();
        assert!(
            events_c.contains(&DomainUserControlFetchProgress::DiscoveredHeads(
                CanonicalSet::new(vec![c_rec_id])
            ))
        );
        assert!(events_c.contains(&DomainUserControlFetchProgress::Retained(
            carol.genesis.id()
        )));
        assert!(events_c.contains(&DomainUserControlFetchProgress::Retained(c1_id)));
        assert!(events_c.contains(&DomainUserControlFetchProgress::Retained(c2_id)));
        assert!(events_c.contains(&DomainUserControlFetchProgress::Retained(c_rec_id)));
        assert_eq!(
            events_c.last(),
            Some(&DomainUserControlFetchProgress::Complete)
        );

        // 2. DeviceSession stayed alive! Reuse the SAME connection to reconcile removed author Dave.
        let (srv_d, fetch_d) =
            open_domain_user_control_fetch(&a, &b, &sender, &receiver, DOMAIN, dave.subject.user)
                .await;
        let (srv_res, events_d) = tokio::join!(
            serve_domain_user_control_loop(&sender, srv_d),
            run_domain_user_control_fetch(&mut receiver, fetch_d, Entropy(0x63))
        );
        srv_res.unwrap();
        assert!(events_d.contains(&DomainUserControlFetchProgress::Retained(dave.genesis.id())));
        assert!(events_d.contains(&DomainUserControlFetchProgress::Retained(d1_id)));
        assert_eq!(
            events_d.last(),
            Some(&DomainUserControlFetchProgress::Complete)
        );

        // 3. Query non-participant Erin over UDP -> HeadsUnavailable (idempotent until retry) & Unavailable Original.
        let (srv_e, mut fetch_e) =
            open_domain_user_control_fetch(&a, &b, &sender, &receiver, DOMAIN, erin.subject.user)
                .await;
        let (srv_res, ()) = tokio::join!(serve_domain_user_control_loop(&sender, srv_e), async {
            assert_eq!(
                fetch_e.advance(&mut receiver, &mut Entropy(0x64)).unwrap(),
                DomainUserControlFetchProgress::NeedsNetwork(
                    ReplicaDomainUserControlRequest::Heads
                )
            );
            fetch_e = fetch_e.exchange().await.unwrap();
            assert_eq!(
                fetch_e.advance(&mut receiver, &mut Entropy(0x65)).unwrap(),
                DomainUserControlFetchProgress::HeadsUnavailable
            );
            assert_eq!(
                fetch_e.advance(&mut receiver, &mut Entropy(0x66)).unwrap(),
                DomainUserControlFetchProgress::HeadsUnavailable
            );
            fetch_e.retry_unavailable().unwrap();
            assert_eq!(
                fetch_e.advance(&mut receiver, &mut Entropy(0x67)).unwrap(),
                DomainUserControlFetchProgress::NeedsNetwork(
                    ReplicaDomainUserControlRequest::Heads
                )
            );
            drop(fetch_e);
        });
        assert!(srv_res.is_err());

        let opening = b
            .begin_domain_user_control(
                receiver.kernel().unwrap(),
                DOMAIN,
                erin.subject.user,
                BUDGET,
            )
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::DomainUserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        let srv = incoming.qualify(&sender).unwrap();
        let (srv_res, response) =
            tokio::join!(serve_domain_user_control_loop(&sender, srv), async {
                let (client, response) = client
                    .unwrap()
                    .exchange(ReplicaDomainUserControlRequest::Original(erin.genesis.id()))
                    .await
                    .unwrap();
                client.finish().unwrap();
                response
            });
        assert_eq!(response, ReplicaDomainUserControlResponse::Unavailable);
        srv_res.unwrap();

        // Cold SQLite reopen verifies durable Carol & Dave states.
        drop(receiver);
        let reopened = ResourceSession::open(
            SqliteRepository::open(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x68),
        )
        .unwrap();
        let kernel = reopened.kernel().unwrap();
        assert_eq!(
            kernel
                .identity(carol.subject.user)
                .unwrap()
                .current_control(),
            Ok(c_rec_id)
        );
        assert_eq!(
            kernel
                .identity(dave.subject.user)
                .unwrap()
                .current_control(),
            Ok(d1_id)
        );
        assert_eq!(
            kernel.identity(carol.subject.user).unwrap().status(),
            ControlStatus::Ready
        );

        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[tokio::test]
async fn domain_user_control_rejects_unadmitted_peer_and_lock_cancels_inflight_exchange() {
    deadline(async {
        // Pending peer denied at qualify().
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, false);
        let receiver = session(&pair.actors);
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
            .begin_domain_user_control(
                receiver.kernel().unwrap(),
                DOMAIN,
                pair.actors[0].subject.user,
                BUDGET,
            )
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::DomainUserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        assert!(matches!(
            incoming.qualify(&sender),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::NotAuthorized
            )))
        ));
        let exchanged = client
            .unwrap()
            .exchange(ReplicaDomainUserControlRequest::Heads)
            .await;
        assert!(matches!(
            exchanged,
            Err(TransportError::UnexpectedEnd
                | TransportError::ReadExact(_)
                | TransportError::Read(_)
                | TransportError::Connection(_))
        ));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();

        // Locking mid-exchange cancels in-flight DomainUserControlFetch cleanly.
        let pair = Pair::new().await;
        let (sender, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        let mut receiver = session(&pair.actors);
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
            .begin_domain_user_control(
                receiver.kernel().unwrap(),
                DOMAIN,
                pair.actors[0].subject.user,
                BUDGET,
            )
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::DomainUserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        let server = incoming.qualify(&sender).unwrap();
        let mut fetch = client.unwrap().begin_reconcile(&receiver).unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut Entropy(0x70)).unwrap(),
            DomainUserControlFetchProgress::NeedsNetwork(ReplicaDomainUserControlRequest::Heads)
        );
        receiver.lock().unwrap();
        assert!(matches!(
            fetch.exchange().await,
            Err(TransportError::Rule(RuleError::StaleGeneration))
        ));
        assert!(matches!(
            pin!(server.receive()).poll(&mut Context::from_waker(Waker::noop())),
            std::task::Poll::Pending | std::task::Poll::Ready(_)
        ));
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
