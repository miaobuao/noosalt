use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use peer_transport::{
    RecoveryControlFetch, RecoveryControlFetchProgress, RecoveryControlServer, RecoveryIncoming,
    ReplicaIncoming, TransportEndpoint, TransportError, UserControlFetch, UserControlFetchProgress,
    UserControlServer,
};
use peer_workflows::ResourceSession;
use protocol_crypto::{
    DeviceSigningKey, ManagementSigningKey, RecoveryMaterialBinding, RecoveryMaterialCheck,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::replication::{
    RecoveryUserControlRequest, ReplicaStreamScope, ReplicaUserControlRequest,
};
use protocol_types::{CanonicalSet, DeviceRef, EndpointId, IntentNonce, UserControlId};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use replica_kernel::replication::ReplicaUserControlResponse;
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

async fn serve_user_control_loop<R: Repository>(
    session: &ResourceSession<R>,
    mut server: UserControlServer<'_>,
) {
    while let Some(request) = server.receive().await.unwrap() {
        let mut reply = request.prepare_reply(session).unwrap();
        server = poll_fn(|cx| reply.poll_send(session, cx)).await.unwrap();
    }
}

async fn run_user_control_fetch<'c, R: Repository>(
    session: &mut ResourceSession<R>,
    mut fetch: UserControlFetch<'c>,
    mut entropy: Entropy,
) -> Vec<UserControlFetchProgress> {
    let mut events = Vec::new();
    loop {
        match fetch.advance(session, &mut entropy).unwrap() {
            UserControlFetchProgress::NeedsNetwork(req) => {
                events.push(UserControlFetchProgress::NeedsNetwork(req));
                fetch = fetch.exchange().await.unwrap();
            }
            step @ UserControlFetchProgress::Complete => {
                events.push(step);
                fetch.finish(session).unwrap();
                return events;
            }
            step => {
                if let UserControlFetchProgress::Unavailable(_) = step {
                    panic!("unexpected Unavailable step: {step:?}");
                }
                events.push(step);
            }
        }
    }
}

async fn serve_recovery_control_loop<R: Repository>(
    session: &ResourceSession<R>,
    mut server: RecoveryControlServer<'_>,
) {
    while let Some(request) = server.receive().await.unwrap() {
        let mut reply = request.prepare_reply(session).unwrap();
        server = poll_fn(|cx| reply.poll_send(session, cx)).await.unwrap();
    }
}

async fn run_recovery_control_fetch<'c, R: Repository>(
    session: &mut ResourceSession<R>,
    mut fetch: RecoveryControlFetch<'c>,
    mut entropy: Entropy,
) -> Vec<RecoveryControlFetchProgress> {
    let mut events = Vec::new();
    loop {
        match fetch.advance(session, &mut entropy).unwrap() {
            RecoveryControlFetchProgress::NeedsNetwork(req) => {
                events.push(RecoveryControlFetchProgress::NeedsNetwork(req));
                fetch = fetch.exchange().await.unwrap();
            }
            step @ RecoveryControlFetchProgress::Complete => {
                events.push(step);
                fetch.finish(session).unwrap();
                return events;
            }
            step => {
                if let RecoveryControlFetchProgress::Unavailable(_) = step {
                    panic!("unexpected Unavailable step: {step:?}");
                }
                events.push(step);
            }
        }
    }
}

#[tokio::test]
async fn user_control_fetch_reconciles_fork_merge_chain_over_udp_and_reauthenticates() {
    deadline(async {
        let pair = Pair::new().await;
        let mut sender = session(&pair.actors);
        let mut receiver = session(&pair.actors);
        let bob = &pair.actors[1];

        let b1 = enrollment_record(bob, bob.genesis.id(), 0x60);
        let b1_id = UserControlId::from_object_id(b1.object_id());
        let b2 = enrollment_record(bob, bob.genesis.id(), 0x61);
        let b2_id = UserControlId::from_object_id(b2.object_id());
        let merge_mgr = ManagementSigningKey::generate(
            ControlScope::User(bob.subject.user),
            &mut Entropy(0x62),
        )
        .unwrap();
        let rec = UserRecovery::sign(
            CanonicalSet::new(vec![b1_id, b2_id]),
            b1_id,
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, bob.subject, &merge_mgr).unwrap()),
            },
            IntentNonce::from_bytes([0x63; 32]),
            &bob.root,
        )
        .unwrap();
        let rec_id = rec.id();
        let c3 = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::User(bob.subject.user),
                    predecessor: rec_id,
                    term: 1,
                    requester: DeviceRef {
                        subject: bob.subject,
                        control: rec_id,
                    },
                    nonce: IntentNonce::from_bytes([0x64; 32]),
                    action: DeviceChanges {
                        enroll: vec![
                            DeviceRegistration::sign(
                                bob.subject.user,
                                EndpointId::from_bytes([0x65; 32]),
                                [0x66; 32],
                                &DeviceSigningKey::generate(&mut Entropy(0x67)).unwrap(),
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                },
                &bob.device,
            )
            .unwrap(),
            DeviceRef {
                subject: bob.subject,
                control: rec_id,
            },
            &merge_mgr,
        )
        .unwrap();
        let c3_id = UserControlId::from_object_id(c3.object_id());

        for tr in [
            ControlTransition::ObserveUser(Box::new(b1)),
            ControlTransition::ObserveUser(Box::new(b2)),
            ControlTransition::RecoverUser(Box::new(rec)),
            ControlTransition::ObserveUser(Box::new(c3)),
        ] {
            sender.apply_control(tr, &mut Entropy(0x70)).unwrap();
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

        let opening = b
            .begin_user_control(receiver.kernel().unwrap(), BUDGET)
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        let server = incoming.qualify(&sender).unwrap();
        let fetch = client.unwrap().begin_reconcile(&receiver).unwrap();

        let ((), events) = tokio::join!(
            serve_user_control_loop(&sender, server),
            run_user_control_fetch(&mut receiver, fetch, Entropy(0x80))
        );

        assert!(events.contains(&UserControlFetchProgress::DiscoveredHead(c3_id)));
        assert!(events.contains(&UserControlFetchProgress::Retained(b1_id)));
        assert!(events.contains(&UserControlFetchProgress::Retained(b2_id)));
        assert!(events.contains(&UserControlFetchProgress::Retained(rec_id)));
        assert!(events.contains(&UserControlFetchProgress::Retained(c3_id)));
        assert_eq!(events.last(), Some(&UserControlFetchProgress::Complete));
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .current_control(),
            Ok(c3_id)
        );
        // Old DeviceSession ended on the first accepted user commit.
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .check_device_session(b.session(), b.observation()),
            Err(RuleError::StaleGeneration)
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();

        // Re-authenticate fresh connection: begin_reconcile discovers c3_id and completes with zero Original fetches.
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
            .begin_user_control(receiver.kernel().unwrap(), BUDGET)
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        let server = incoming.qualify(&sender).unwrap();
        let fetch = client.unwrap().begin_reconcile(&receiver).unwrap();
        let ((), events) = tokio::join!(
            serve_user_control_loop(&sender, server),
            run_user_control_fetch(&mut receiver, fetch, Entropy(0x81))
        );
        assert_eq!(
            events,
            vec![
                UserControlFetchProgress::NeedsNetwork(ReplicaUserControlRequest::Head),
                UserControlFetchProgress::DiscoveredHead(c3_id),
                UserControlFetchProgress::Complete,
            ]
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn user_control_fetch_latches_unavailable_rejects_unavailable_head_and_resumes_sqlite() {
    use local_repository::SqliteRepository;

    deadline(async {
        let pair = Pair::new().await;
        let mut sender = session(&pair.actors);
        let bob = &pair.actors[1];
        let c1 = enrollment_record(bob, bob.genesis.id(), 0x60);
        let c1_id = UserControlId::from_object_id(c1.object_id());
        let c2 = enrollment_record(bob, c1_id, 0x61);
        let c2_id = UserControlId::from_object_id(c2.object_id());

        let scratch = Scratch::new();
        let db_path = scratch.0.join("receiver.sqlite");
        let mut receiver = ResourceSession::create(
            SqliteRepository::create(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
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
                    &mut Entropy(0xf1),
                )
                .unwrap();
        }
        // Hold back c1 initially on sender while advertising c1 -> later c2.
        sender
            .apply_control(
                ControlTransition::ObserveUser(Box::new(c1.clone())),
                &mut Entropy(0x70),
            )
            .unwrap();
        sender
            .apply_control(
                ControlTransition::ObserveUser(Box::new(c2)),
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

        // First verify Unavailable for a missing Original ID latches until retry_unavailable.
        let fake_id =
            UserControlId::from_object_id(protocol_types::ObjectId::from_bytes([0xde; 32]));
        let opening = b
            .begin_user_control(receiver.kernel().unwrap(), BUDGET)
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        let mut server = incoming.qualify(&sender).unwrap();
        let mut missing_fetch = client
            .unwrap()
            .begin_fetch(&receiver, &CanonicalSet::new(vec![fake_id]))
            .unwrap();
        assert_eq!(
            missing_fetch
                .advance(&mut receiver, &mut NoEntropy)
                .unwrap(),
            UserControlFetchProgress::NeedsNetwork(ReplicaUserControlRequest::Original(fake_id))
        );
        let (srv_res, cli_res) = tokio::join!(
            async {
                let req = server.receive().await.unwrap().unwrap();
                let mut reply = req.prepare_reply(&sender).unwrap();
                poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap()
            },
            missing_fetch.exchange()
        );
        server = srv_res;
        let mut missing_fetch = cli_res.unwrap();
        assert_eq!(
            missing_fetch
                .advance(&mut receiver, &mut NoEntropy)
                .unwrap(),
            UserControlFetchProgress::Unavailable(fake_id)
        );
        // Latch holds without network until retry_unavailable.
        assert_eq!(
            missing_fetch
                .advance(&mut receiver, &mut NoEntropy)
                .unwrap(),
            UserControlFetchProgress::Unavailable(fake_id)
        );
        missing_fetch.retry_unavailable().unwrap();
        assert_eq!(
            missing_fetch
                .advance(&mut receiver, &mut NoEntropy)
                .unwrap(),
            UserControlFetchProgress::NeedsNetwork(ReplicaUserControlRequest::Original(fake_id))
        );
        drop(missing_fetch);
        assert!(server.receive().await.is_err());

        // Commit only c1 into receiver SQLite locally, reopen cold, then reconcile c2 over UDP skipping c1.
        receiver
            .apply_control(
                ControlTransition::ObserveUser(Box::new(c1)),
                &mut Entropy(0x72),
            )
            .unwrap();
        drop((receiver, a, b));
        wa.await.unwrap();
        wb.await.unwrap();

        let mut reopened = ResourceSession::open(
            SqliteRepository::open(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x73),
        )
        .unwrap();
        assert_eq!(
            reopened
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .current_control(),
            Ok(c1_id)
        );
        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), reopened.kernel().unwrap()],
        )
        .await;
        let opening = b
            .begin_user_control(reopened.kernel().unwrap(), BUDGET)
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), a.accept_replica());
        let ReplicaIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        let server = incoming.qualify(&sender).unwrap();
        let fetch = client.unwrap().begin_reconcile(&reopened).unwrap();
        let ((), events) = tokio::join!(
            serve_user_control_loop(&sender, server),
            run_user_control_fetch(&mut reopened, fetch, Entropy(0x74))
        );
        assert!(!events.contains(&UserControlFetchProgress::NeedsNetwork(
            ReplicaUserControlRequest::Original(c1_id)
        )));
        assert_eq!(events.last(), Some(&UserControlFetchProgress::Complete));
        assert_eq!(
            reopened
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .current_control(),
            Ok(c2_id)
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();

        // Also explicitly verify Unavailable for Head fails with UnexpectedReply on advance.
        let raw_pair = RawPair::new().await;
        let mut raw_session = session(&raw_pair.actors);
        let (transport, watcher, raw) = raw_pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(
            transport,
            &raw,
            &raw_pair.actors,
            raw_session.kernel().unwrap(),
        )
        .await;
        let opening = link
            .begin_user_control(raw_session.kernel().unwrap(), BUDGET)
            .unwrap();
        let (client, (mut srv_send, mut srv_recv)) = tokio::join!(opening.open(), async {
            let (send, mut recv) = raw.accept_bi().await.unwrap();
            assert_eq!(
                raw_read(&mut recv, BUDGET).await,
                ReplicaStreamScope::UserControl.to_canonical_bytes()
            );
            (send, recv)
        });
        let mut bad_head_fetch = client.unwrap().begin_reconcile(&raw_session).unwrap();
        assert_eq!(
            bad_head_fetch
                .advance(&mut raw_session, &mut NoEntropy)
                .unwrap(),
            UserControlFetchProgress::NeedsNetwork(ReplicaUserControlRequest::Head)
        );
        let (exchanged, ()) = tokio::join!(bad_head_fetch.exchange(), async {
            assert_eq!(
                raw_read(&mut srv_recv, BUDGET).await,
                ReplicaUserControlRequest::Head.to_canonical_bytes()
            );
            raw_write(
                &mut srv_send,
                &ReplicaUserControlResponse::Unavailable.to_canonical_bytes(),
            )
            .await;
            srv_send.finish().unwrap();
        });
        let mut bad_head_fetch = exchanged.unwrap();
        assert!(matches!(
            bad_head_fetch.advance(&mut raw_session, &mut NoEntropy),
            Err(TransportError::UnexpectedReply)
        ));
        drop(bad_head_fetch);
        drop((srv_send, srv_recv, link));
        watcher.await.unwrap();
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn recovery_control_fetch_bootstraps_empty_sqlite_store_resolves_fork_and_upgrades_into_device_connection()
 {
    use local_repository::SqliteRepository;

    deadline(async {
        let verifier_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let prover_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let bob = Actor::new(30, verifier_ep.id());
        let mut sender = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        sender
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(bob.genesis.clone()),
                    expected_user: bob.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0xf1),
            )
            .unwrap();
        let b1 = enrollment_record(&bob, bob.genesis.id(), 0x60);
        let b1_id = UserControlId::from_object_id(b1.object_id());
        let b2 = enrollment_record(&bob, bob.genesis.id(), 0x61);
        let b2_id = UserControlId::from_object_id(b2.object_id());
        for record in [b1, b2] {
            sender
                .apply_control(
                    ControlTransition::ObserveUser(Box::new(record)),
                    &mut Entropy(0x70),
                )
                .unwrap();
        }

        let (out, incoming) = tokio::join!(
            prover_ep.connect_recovery(verifier_ep.addr()),
            verifier_ep.accept()
        );
        let (p_t, pw) = out.unwrap();
        let (v_t, vw) = incoming.unwrap().unwrap();
        let vw = tokio::spawn(vw);
        let pw = tokio::spawn(pw);
        let vh = v_t
            .begin_recovery_session(
                sender.kernel().unwrap(),
                PROFILE,
                bob.subject.user,
                &mut Entropy(0x50),
            )
            .unwrap();
        let ph = p_t.accept_recovery_session();
        let (v_peer, p_res) = tokio::join!(vh.exchange(), async {
            let challenge = ph.receive_challenge().await?;
            challenge.prove(PROFILE, &bob.root)?.send_proof().await
        });
        let v_conn = v_peer.unwrap().finish(sender.kernel().unwrap()).unwrap();
        let p_conn = p_res.unwrap();

        let binding = RecoveryMaterialBinding {
            user: bob.subject.user,
            profile: IDENTITY_PROFILE,
            public_key: bob.root.recovery_public_key(),
        };
        let check = RecoveryMaterialCheck::new(binding, &mut Entropy(0xa1)).unwrap();
        let material = bob.root.verify_recovery_material(&check).unwrap();

        // Mid-flight cancellation via lock() on a disposable empty session wakes exchange().
        {
            let mut cancel_session = ResourceSession::create(
                TestRepository::default(),
                STORE,
                store_key(),
                &mut Entropy(0xa2),
            )
            .unwrap();
            let opening = p_conn.begin_user_control(BUDGET).unwrap();
            let (client, incoming) = tokio::join!(opening.open(), v_conn.accept_recovery());
            let RecoveryIncoming::UserControl(incoming) = incoming.unwrap() else {
                panic!("expected user-control recovery stream");
            };
            let server = incoming.qualify(&sender).unwrap();
            let mut cancel_fetch = client
                .unwrap()
                .begin_reconcile(&cancel_session, &material)
                .unwrap();
            assert_eq!(
                cancel_fetch
                    .advance(&mut cancel_session, &mut NoEntropy)
                    .unwrap(),
                RecoveryControlFetchProgress::NeedsNetwork(RecoveryUserControlRequest::Heads)
            );
            let mut exchanging = pin!(cancel_fetch.exchange());
            let req = tokio::select! {
                req = server.receive() => req.unwrap().unwrap(),
                _ = &mut exchanging => panic!("recovery fetch returned without server response"),
            };
            let wakes = Arc::<Wakes>::default();
            let waker = Waker::from(wakes.clone());
            assert!(
                exchanging
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let before = wakes.count();
            cancel_session.lock().unwrap();
            assert!(wakes.count() > before);
            assert!(matches!(
                exchanging
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(TransportError::Rule(RuleError::StaleGeneration)))
            ));
            drop(req);
        }

        // Bootstrap an empty SQLite store across the UDP recovery stream without inventing keys or setup.
        let scratch = Scratch::new();
        let db_path = scratch.0.join("prover.sqlite");
        let mut prover_session = ResourceSession::create(
            SqliteRepository::create(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0xa3),
        )
        .unwrap();
        assert_eq!(prover_session.user_setup_status().unwrap(), None);

        let opening = p_conn.begin_user_control(BUDGET).unwrap();
        let (client, incoming) = tokio::join!(opening.open(), v_conn.accept_recovery());
        let RecoveryIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("expected user-control recovery stream");
        };
        let server = incoming.qualify(&sender).unwrap();
        let fetch = client
            .unwrap()
            .begin_reconcile(&prover_session, &material)
            .unwrap();
        let ((), events) = tokio::join!(
            serve_recovery_control_loop(&sender, server),
            run_recovery_control_fetch(&mut prover_session, fetch, Entropy(0xa4))
        );
        assert!(events.contains(&RecoveryControlFetchProgress::NeedsNetwork(
            RecoveryUserControlRequest::Heads
        )));
        assert!(
            events.contains(&RecoveryControlFetchProgress::DiscoveredHeads(
                CanonicalSet::new(vec![b1_id, b2_id])
            ))
        );
        assert_eq!(
            events
                .iter()
                .filter(|step| **step == RecoveryControlFetchProgress::Staged(bob.genesis.id()))
                .count(),
            1
        );
        assert!(events.contains(&RecoveryControlFetchProgress::Retained(bob.genesis.id())));
        assert!(events.contains(&RecoveryControlFetchProgress::Retained(b1_id)));
        assert!(events.contains(&RecoveryControlFetchProgress::Retained(b2_id)));
        assert_eq!(events.last(), Some(&RecoveryControlFetchProgress::Complete));
        assert_eq!(prover_session.user_setup_status().unwrap(), None);
        assert_eq!(
            prover_session
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .status(),
            ControlStatus::Fork
        );

        // Resolve the fork while enrolling a fresh DeviceSigningKey bound to prover_ep.id().
        let new_device_key = DeviceSigningKey::generate(&mut Entropy(0xb0)).unwrap();
        let new_reg = DeviceRegistration::sign(
            bob.subject.user,
            prover_ep.id(),
            [0xb1; 32],
            &new_device_key,
        )
        .unwrap();
        let new_subject = new_reg.subject;
        let new_mgr = ManagementSigningKey::generate(
            ControlScope::User(bob.subject.user),
            &mut Entropy(0xb2),
        )
        .unwrap();
        let rec = UserRecovery::sign(
            CanonicalSet::new(vec![b1_id, b2_id]),
            b1_id,
            DeviceChanges {
                enroll: vec![new_reg],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, new_subject, &new_mgr).unwrap()),
            },
            IntentNonce::from_bytes([0xb3; 32]),
            &bob.root,
        )
        .unwrap();
        let rec_id = rec.id();
        prover_session
            .apply_control(
                ControlTransition::RecoverUser(Box::new(rec.clone())),
                &mut Entropy(0xb4),
            )
            .unwrap();
        sender
            .apply_control(
                ControlTransition::RecoverUser(Box::new(rec)),
                &mut Entropy(0xb5),
            )
            .unwrap();

        // Reopen cold from SQLite; recovery transport refuses DeviceSession upgrade,
        // and a fresh Replication ALPN connection authenticates the recovered device.
        drop(prover_session);
        let mut reopened = ResourceSession::open(
            SqliteRepository::open(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0xb6),
        )
        .unwrap();
        assert_eq!(
            reopened
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .unwrap()
                .current_control(),
            Ok(rec_id)
        );
        let v_caller = sender
            .kernel()
            .unwrap()
            .authenticate(bob.subject, &bob.device)
            .unwrap();
        let p_caller = reopened
            .kernel()
            .unwrap()
            .authenticate(new_subject, &new_device_key)
            .unwrap();
        assert!(matches!(
            v_conn.into_transport().begin_device_session(
                sender.kernel().unwrap(),
                &v_caller,
                PROFILE,
                new_subject,
                &mut Entropy(0xb7),
            ),
            Err(TransportError::WrongProtocol)
        ));
        drop(p_conn);
        vw.await.unwrap();
        pw.await.unwrap();

        let (out_dev, incoming_dev) =
            tokio::join!(prover_ep.connect(verifier_ep.addr()), verifier_ep.accept());
        let (p_t, pw) = out_dev.unwrap();
        let (v_t, vw) = incoming_dev.unwrap().unwrap();
        let vw = tokio::spawn(vw);
        let pw = tokio::spawn(pw);
        let (vh, ph) = (
            v_t.begin_device_session(
                sender.kernel().unwrap(),
                &v_caller,
                PROFILE,
                new_subject,
                &mut Entropy(0xb7),
            )
            .unwrap(),
            p_t.begin_device_session(
                reopened.kernel().unwrap(),
                &p_caller,
                PROFILE,
                bob.subject,
                &mut Entropy(0xb8),
            )
            .unwrap(),
        );
        let [v_hello, p_hello] = exchange_hellos([vh, ph]).await;
        let [v_proof, p_proof] = exchange_proofs([
            v_hello
                .prove(sender.kernel().unwrap(), &bob.device)
                .unwrap(),
            p_hello
                .prove(reopened.kernel().unwrap(), &new_device_key)
                .unwrap(),
        ])
        .await;
        let v_dev = v_proof.finish(sender.kernel().unwrap()).unwrap();
        let p_dev = p_proof.finish(reopened.kernel().unwrap()).unwrap();

        let opening = p_dev
            .begin_user_control(reopened.kernel().unwrap(), BUDGET)
            .unwrap();
        let (client, incoming) = tokio::join!(opening.open(), v_dev.accept_replica());
        let ReplicaIncoming::UserControl(incoming) = incoming.unwrap() else {
            panic!("wrong stream kind")
        };
        let server = incoming.qualify(&sender).unwrap();
        let fetch = client.unwrap().begin_reconcile(&reopened).unwrap();
        let ((), events) = tokio::join!(
            serve_user_control_loop(&sender, server),
            run_user_control_fetch(&mut reopened, fetch, Entropy(0xb9))
        );
        assert_eq!(
            events,
            vec![
                UserControlFetchProgress::NeedsNetwork(ReplicaUserControlRequest::Head),
                UserControlFetchProgress::DiscoveredHead(rec_id),
                UserControlFetchProgress::Complete,
            ]
        );

        drop((v_dev, p_dev));
        verifier_ep.close().await;
        prover_ep.close().await;
        vw.await.unwrap();
        pw.await.unwrap();
    })
    .await;
}
