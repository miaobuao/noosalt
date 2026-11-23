use std::future::poll_fn;

use local_repository::SqliteRepository;
use peer_transport::{
    DomainControlClient, DomainControlFetch, DomainControlFetchProgress, DomainControlServer,
    DomainUserControlFetch, DomainUserControlFetchProgress, DomainUserControlServer,
    ReplicaIncoming, TransportError,
};
use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::ManagementSigningKey;
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::replication::{ReplicaDomainControlRequest, ReplicaStreamScope};
use protocol_types::seal::{HistorySeal, HistorySealIndex};
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceRef, DomainControlId, Ed25519Signature, EndpointId,
    IntentNonce,
};
use replica_kernel::authority::{
    DomainChange, DomainGenesis, DomainProposal, DomainRecovery, Role,
};
use replica_kernel::replication::ReplicaDomainControlResponse;
use replica_kernel::repository::Repository;
use replica_kernel::{
    Appointment, ControlRecord, ControlTransition, Request, RuleError, SignedRequest,
};

use super::*;

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
fn sign_domain_control(
    domain: AccessDomainId,
    predecessor: DomainControlId,
    term: u64,
    requester: &Actor,
    requester_control: protocol_types::UserControlId,
    host: &Actor,
    host_control: protocol_types::UserControlId,
    manager: &ManagementSigningKey,
    change: DomainChange,
    seal: HistorySeal,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let requester_ref = DeviceRef {
        subject: requester.subject,
        control: requester_control,
    };
    let host_ref = DeviceRef {
        subject: host.subject,
        control: host_control,
    };
    let request = Request {
        scope: ControlScope::Domain(domain),
        predecessor,
        term,
        requester: requester_ref,
        nonce: IntentNonce::from_bytes([nonce; 32]),
        action: DomainProposal { change, seal },
    };
    ControlRecord::sign(
        SignedRequest::sign(request, &requester.device).unwrap(),
        host_ref,
        manager,
    )
    .unwrap()
}

async fn open_domain_control_fetch<'c, R1: Repository, R2: Repository>(
    server_link: &'c peer_transport::DeviceConnection,
    client_link: &'c peer_transport::DeviceConnection,
    server: &ResourceSession<R1>,
    client: &ResourceSession<R2>,
    domain: AccessDomainId,
) -> (DomainControlServer<'c>, DomainControlClient<'c>) {
    let opening = client_link
        .begin_domain_control(client.kernel().unwrap(), domain, BUDGET)
        .unwrap();
    let (client_res, incoming) = tokio::join!(opening.open(), server_link.accept_replica());
    let ReplicaIncoming::DomainControl(incoming) = incoming.unwrap() else {
        panic!("wrong replica stream kind for domain control");
    };
    (incoming.qualify(server).unwrap(), client_res.unwrap())
}

async fn serve_domain_control_loop<R: Repository>(
    session: &ResourceSession<R>,
    mut server: DomainControlServer<'_>,
) -> Result<(), TransportError> {
    while let Some(request) = server.receive().await? {
        let mut reply = request.prepare_reply(session)?;
        server = poll_fn(|cx| reply.poll_send(session, cx)).await?;
    }
    Ok(())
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
            step => events.push(step),
        }
    }
}

async fn run_domain_control_fetch<'c, R: Repository>(
    session: &mut ResourceSession<R>,
    mut fetch: DomainControlFetch<'c>,
    mut entropy: Entropy,
) -> Vec<DomainControlFetchProgress> {
    let mut events = Vec::new();
    loop {
        match fetch.advance(session, &mut entropy).unwrap() {
            DomainControlFetchProgress::NeedsNetwork(req) => {
                events.push(DomainControlFetchProgress::NeedsNetwork(req));
                fetch = fetch.exchange().await.unwrap();
            }
            step @ DomainControlFetchProgress::Complete => {
                events.push(step);
                fetch.finish(session).unwrap();
                return events;
            }
            step => events.push(step),
        }
    }
}

#[tokio::test]
async fn space_bootstrap_fetches_third_party_participant_concurrently_over_udp_and_sqlite() {
    deadline(async {
        let pair = Pair::new().await;
        let alice = &pair.actors[0];
        let bob = &pair.actors[1];
        let carol = Actor::new(50, EndpointId::from_bytes([0x50; 32]));

        let mut sender = session(&pair.actors);
        sender
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(carol.genesis.clone()),
                    expected_user: carol.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0x41),
            )
            .unwrap();
        let mgr0 = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x42))
            .unwrap();
        let alice_ref = DeviceRef {
            subject: alice.subject,
            control: alice.genesis.id(),
        };
        let carol_ref = DeviceRef {
            subject: carol.subject,
            control: carol.genesis.id(),
        };
        let dom_gen = DomainGenesis::sign(
            DOMAIN,
            alice_ref,
            Appointment::new(0, alice.subject, &mgr0).unwrap(),
            alice_ref,
            protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
            IntentNonce::from_bytes([0x10; 32]),
            &alice.device,
        )
        .unwrap();
        let dom_gen_id = dom_gen.id();
        sender
            .apply_control(
                ControlTransition::CreateDomain(Box::new(dom_gen)),
                &mut Entropy(0x43),
            )
            .unwrap();

        let add_carol = sign_domain_control(
            DOMAIN,
            dom_gen_id,
            0,
            alice,
            alice.genesis.id(),
            alice,
            alice.genesis.id(),
            &mgr0,
            DomainChange::SetMember {
                user: carol.subject.user,
                role: Some(Role::Manager {
                    editors: true,
                    viewers: true,
                }),
            },
            HistorySeal::empty(DOMAIN),
            0x11,
        );
        let add_carol_id = DomainControlId::from_object_id(add_carol.object_id());
        sender
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(add_carol)),
                &mut Entropy(0x44),
            )
            .unwrap();

        let mgr1 = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x45))
            .unwrap();
        let handoff_carol = sign_domain_control(
            DOMAIN,
            add_carol_id,
            0,
            alice,
            alice.genesis.id(),
            alice,
            alice.genesis.id(),
            &mgr0,
            DomainChange::Handoff {
                manager: Appointment::new(1, carol.subject, &mgr1).unwrap(),
                host: carol_ref,
            },
            HistorySeal::empty(DOMAIN),
            0x12,
        );
        let handoff_carol_id = DomainControlId::from_object_id(handoff_carol.object_id());
        sender
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(handoff_carol)),
                &mut Entropy(0x46),
            )
            .unwrap();

        let add_bob = sign_domain_control(
            DOMAIN,
            handoff_carol_id,
            1,
            alice,
            alice.genesis.id(),
            &carol,
            carol.genesis.id(),
            &mgr1,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Editor),
            },
            HistorySeal::empty(DOMAIN),
            0x13,
        );
        let add_bob_id = DomainControlId::from_object_id(add_bob.object_id());
        sender
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(add_bob)),
                &mut Entropy(0x47),
            )
            .unwrap();
        for (idx, id) in [add_carol_id, handoff_carol_id, add_bob_id]
            .into_iter()
            .enumerate()
        {
            sender
                .finish_domain(
                    DOMAIN,
                    id,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x48 + u8::try_from(idx).unwrap()),
                )
                .unwrap();
        }

        // Bob has SQLite storage with Alice & Bob user genesis only — no Carol, no DOMAIN.
        let scratch = Scratch::new();
        let db_path = scratch.0.join("bootstrap.sqlite");
        let mut receiver = ResourceSession::create(
            SqliteRepository::create(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x50),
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
                    &mut Entropy(0x51),
                )
                .unwrap();
        }
        assert!(
            receiver
                .kernel()
                .unwrap()
                .identity(carol.subject.user)
                .is_err()
        );
        assert!(receiver.kernel().unwrap().authority(DOMAIN).is_err());

        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;

        let (srv_dom, client_dom) =
            open_domain_control_fetch(&a, &b, &sender, &receiver, DOMAIN).await;
        let dom_fetch = client_dom
            .begin_reconcile(&receiver, Some(dom_gen_id))
            .unwrap();
        assert_eq!(dom_fetch.domain(), DOMAIN);
        assert_eq!(dom_fetch.expected_genesis(), dom_gen_id);

        // Serve DomainControl stream concurrently while a second stream fetches Carol's UserControl
        // and a third DomainControl stream verifies connection liveness after finish.
        let (srv_dom_res, extra_streams_res, client_events) = tokio::join!(
            serve_domain_control_loop(&sender, srv_dom),
            async {
                let ReplicaIncoming::DomainUserControl(user_inc) =
                    a.accept_replica().await.unwrap()
                else {
                    panic!("expected concurrent DomainUserControl stream");
                };
                assert_eq!(user_inc.domain(), DOMAIN);
                assert_eq!(user_inc.user(), carol.subject.user);
                let srv_user = user_inc.qualify(&sender).unwrap();
                serve_domain_user_control_loop(&sender, srv_user)
                    .await
                    .unwrap();

                let ReplicaIncoming::DomainControl(dom_inc2) = a.accept_replica().await.unwrap()
                else {
                    panic!("expected post-finish DomainControl liveness check stream");
                };
                serve_domain_control_loop(&sender, dom_inc2.qualify(&sender).unwrap())
                    .await
                    .unwrap();
            },
            async {
                let mut fetch = dom_fetch;
                let mut events = Vec::new();
                let mut fetched_carol = false;
                loop {
                    match fetch.advance(&mut receiver, &mut Entropy(0x52)).unwrap() {
                        DomainControlFetchProgress::NeedsNetwork(req) => {
                            events.push(DomainControlFetchProgress::NeedsNetwork(req));
                            fetch = fetch.exchange().await.unwrap();
                        }
                        DomainControlFetchProgress::NeedUserControl { user, control } => {
                            assert_eq!(user, carol.subject.user);
                            assert_eq!(control, carol.genesis.id());
                            assert!(!fetched_carol);
                            fetched_carol = true;
                            events.push(DomainControlFetchProgress::NeedUserControl {
                                user,
                                control,
                            });

                            // Keep `fetch` (DomainControl stream) open while driving concurrent
                            // participant user-control reconciliation on the same DeviceConnection.
                            let user_client = fetch
                                .begin_participant_user_control(&receiver, user, BUDGET)
                                .unwrap()
                                .open()
                                .await
                                .unwrap();
                            let user_fetch = user_client.begin_reconcile(&receiver).unwrap();
                            let user_events = run_domain_user_control_fetch(
                                &mut receiver,
                                user_fetch,
                                Entropy(0x53),
                            )
                            .await;
                            assert_eq!(
                                user_events.last(),
                                Some(&DomainUserControlFetchProgress::Complete)
                            );
                        }
                        step @ DomainControlFetchProgress::Complete => {
                            events.push(step);
                            fetch.finish(&receiver).unwrap();
                            break;
                        }
                        step => events.push(step),
                    }
                }
                assert!(fetched_carol);

                // DeviceConnection remains live after domain bootstrap finishes.
                let client2 = b
                    .begin_domain_control(receiver.kernel().unwrap(), DOMAIN, BUDGET)
                    .unwrap()
                    .open()
                    .await
                    .unwrap();
                let (client2, head_reply) = client2
                    .exchange(ReplicaDomainControlRequest::Head)
                    .await
                    .unwrap();
                assert_eq!(head_reply, ReplicaDomainControlResponse::Head(add_bob_id));
                client2.finish().unwrap();

                events
            }
        );
        let () = extra_streams_res;
        srv_dom_res.unwrap();

        assert!(client_events.contains(&DomainControlFetchProgress::DiscoveredHead(add_bob_id)));
        assert!(
            client_events.contains(&DomainControlFetchProgress::NeedUserControl {
                user: carol.subject.user,
                control: carol.genesis.id(),
            })
        );
        assert_eq!(
            client_events
                .iter()
                .filter(|step| matches!(step, DomainControlFetchProgress::Retained(_)))
                .cloned()
                .collect::<Vec<_>>(),
            vec![
                DomainControlFetchProgress::Retained(dom_gen_id),
                DomainControlFetchProgress::Retained(add_carol_id),
                DomainControlFetchProgress::Retained(handoff_carol_id),
                DomainControlFetchProgress::Retained(add_bob_id),
            ]
        );
        assert_eq!(
            client_events.last(),
            Some(&DomainControlFetchProgress::Complete)
        );

        drop((receiver, a, b));
        wa.await.unwrap();
        wb.await.unwrap();

        let mut reopened = ResourceSession::open(
            SqliteRepository::open(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x54),
        )
        .unwrap();
        let kernel = reopened.kernel().unwrap();
        assert_eq!(
            kernel
                .identity(carol.subject.user)
                .unwrap()
                .current_control(),
            Ok(carol.genesis.id())
        );
        let authority = kernel.authority(DOMAIN).unwrap();
        assert_eq!(authority.heads(), CanonicalSet::new(vec![add_bob_id]));
        assert_eq!(
            authority.can_read(bob.subject.user),
            Err(RuleError::NotAuthorized)
        );
        for (idx, id) in [add_carol_id, handoff_carol_id, add_bob_id]
            .into_iter()
            .enumerate()
        {
            reopened
                .finish_domain(
                    DOMAIN,
                    id,
                    &HistorySealIndex::empty(DOMAIN),
                    &mut Entropy(0x55 + u8::try_from(idx).unwrap()),
                )
                .unwrap();
        }
        assert_eq!(
            reopened
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .can_read(bob.subject.user),
            Ok(())
        );
    })
    .await;
}

#[tokio::test]
async fn diamond_fork_recovery_settles_selected_ancestor_before_recovery_over_udp_and_sqlite() {
    deadline(async {
        let pair = Pair::new().await;
        let alice = &pair.actors[0];
        let bob = &pair.actors[1];

        let (mut sender, mgr0) = setup(TestRepository::default(), &pair.actors, 0, true);
        let base_id = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();

        let scratch = Scratch::new();
        let db_path = scratch.0.join("diamond.sqlite");
        let (mut receiver, _) = setup(
            SqliteRepository::create(&db_path).unwrap(),
            &pair.actors,
            1,
            true,
        );
        assert_eq!(
            receiver
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control(),
            Ok(base_id)
        );

        let b1 = sign_domain_control(
            DOMAIN,
            base_id,
            0,
            alice,
            alice.genesis.id(),
            alice,
            alice.genesis.id(),
            &mgr0,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Editor),
            },
            HistorySeal::empty(DOMAIN),
            0x20,
        );
        let b1_id = DomainControlId::from_object_id(b1.object_id());
        sender
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(b1)),
                &mut Entropy(0x21),
            )
            .unwrap();

        let b2 = sign_domain_control(
            DOMAIN,
            b1_id,
            0,
            alice,
            alice.genesis.id(),
            alice,
            alice.genesis.id(),
            &mgr0,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Viewer),
            },
            HistorySeal::empty(DOMAIN),
            0x22,
        );
        let b2_id = DomainControlId::from_object_id(b2.object_id());
        let b3 = sign_domain_control(
            DOMAIN,
            b1_id,
            0,
            alice,
            alice.genesis.id(),
            alice,
            alice.genesis.id(),
            &mgr0,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Manager {
                    editors: true,
                    viewers: true,
                }),
            },
            HistorySeal::empty(DOMAIN),
            0x23,
        );
        let b3_id = DomainControlId::from_object_id(b3.object_id());
        let (fork_lo, fork_hi) = if b2_id < b3_id {
            (b2_id, b3_id)
        } else {
            (b3_id, b2_id)
        };
        for rec in [b2, b3] {
            sender
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(rec)),
                    &mut Entropy(0x24),
                )
                .unwrap();
        }
        sender
            .finish_domain(
                DOMAIN,
                b1_id,
                &HistorySealIndex::empty(DOMAIN),
                &mut Entropy(0x25),
            )
            .unwrap();
        let rec_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x26))
                .unwrap();
        let rec = DomainRecovery::sign(
            DomainRecovery {
                domain: DOMAIN,
                owner: alice.subject.user,
                parents: CanonicalSet::new(vec![fork_lo, fork_hi]),
                selected: b1_id,
                manager: Appointment::new(1, alice.subject, &rec_mgr).unwrap(),
                host: DeviceRef {
                    subject: alice.subject,
                    control: alice.genesis.id(),
                },
                nonce: IntentNonce::from_bytes([0x27; 32]),
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            &alice.root,
        )
        .unwrap();
        let rec_id = rec.id();
        sender
            .apply_control(
                ControlTransition::RecoverDomain(Box::new(rec)),
                &mut Entropy(0x28),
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

        let (srv_dom, client_dom) =
            open_domain_control_fetch(&a, &b, &sender, &receiver, DOMAIN).await;
        let fetch = client_dom.begin_reconcile(&receiver, None).unwrap();
        let (srv_res, events) = tokio::join!(
            serve_domain_control_loop(&sender, srv_dom),
            run_domain_control_fetch(&mut receiver, fetch, Entropy(0x29))
        );
        srv_res.unwrap();

        assert!(events.contains(&DomainControlFetchProgress::DiscoveredHead(rec_id)));
        assert!(!events.contains(&DomainControlFetchProgress::NeedsNetwork(
            ReplicaDomainControlRequest::Original(base_id)
        )));
        let commit_events = events
            .iter()
            .filter(|step| {
                matches!(
                    step,
                    DomainControlFetchProgress::Retained(_)
                        | DomainControlFetchProgress::Settled(_)
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            commit_events,
            vec![
                DomainControlFetchProgress::Retained(b1_id),
                DomainControlFetchProgress::Retained(fork_lo),
                DomainControlFetchProgress::Retained(fork_hi),
                DomainControlFetchProgress::Settled(b1_id),
                DomainControlFetchProgress::Retained(rec_id),
            ]
        );
        assert_eq!(events.last(), Some(&DomainControlFetchProgress::Complete));

        drop((receiver, a, b));
        wa.await.unwrap();
        wb.await.unwrap();

        let reopened = ResourceSession::open(
            SqliteRepository::open(&db_path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x2a),
        )
        .unwrap();
        let authority = reopened.kernel().unwrap().authority(DOMAIN).unwrap();
        assert_eq!(authority.heads(), CanonicalSet::new(vec![rec_id]));
        assert_eq!(authority.is_control_ready(b1_id), Ok(true));
        assert_eq!(authority.is_control_ready(rec_id), Ok(true));
        assert_eq!(authority.is_control_ready(fork_lo), Ok(false));
        assert_eq!(authority.is_control_ready(fork_hi), Ok(false));
        assert_eq!(authority.can_read(bob.subject.user), Ok(()));
    })
    .await;
}

#[tokio::test]
async fn domain_control_fetch_enforces_anchor_unavailable_latch_and_lock_cancel_over_udp() {
    deadline(async {
        let raw_pair = RawPair::new().await;
        let alice = &raw_pair.actors[0];
        let mut raw_session = session(&raw_pair.actors);
        let mgr0 = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x30))
            .unwrap();
        let alice_ref = DeviceRef {
            subject: alice.subject,
            control: alice.genesis.id(),
        };
        let real_genesis = DomainGenesis::sign(
            DOMAIN,
            alice_ref,
            Appointment::new(0, alice.subject, &mgr0).unwrap(),
            alice_ref,
            protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
            IntentNonce::from_bytes([0x31; 32]),
            &alice.device,
        )
        .unwrap();
        let real_id = real_genesis.id();
        let wrong_id = DomainGenesis::sign(
            DOMAIN,
            alice_ref,
            Appointment::new(0, alice.subject, &mgr0).unwrap(),
            alice_ref,
            protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
            IntentNonce::from_bytes([0x32; 32]),
            &alice.device,
        )
        .unwrap()
        .id();

        let (transport, watcher, raw) = raw_pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link = authenticate_raw(
            transport,
            &raw,
            &raw_pair.actors,
            raw_session.kernel().unwrap(),
        )
        .await;

        // 1. Missing expected_genesis fails synchronously before sending any request frame.
        let unanchored_opening = link
            .begin_domain_control(raw_session.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap();
        let (unanchored_client, (mut s0_send, _s0_recv)) =
            tokio::join!(unanchored_opening.open(), async {
                let (send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaStreamScope::DomainControl(DOMAIN).to_canonical_bytes()
                );
                (send, recv)
            });
        assert!(matches!(
            unanchored_client
                .unwrap()
                .begin_reconcile(&raw_session, None),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::NotAuthorized
            )))
        ));
        let _ = s0_send.finish();

        // 2. Wrong expected_genesis rejects real Genesis without mutating storage.
        let wrong_client = link
            .begin_domain_control(raw_session.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap()
            .open()
            .await
            .unwrap();
        let (mut wrong_fetch, _) = tokio::join!(
            async {
                let mut f = wrong_client
                    .begin_reconcile(&raw_session, Some(wrong_id))
                    .unwrap();
                assert_eq!(
                    f.advance(&mut raw_session, &mut NoEntropy).unwrap(),
                    DomainControlFetchProgress::NeedsNetwork(ReplicaDomainControlRequest::Head)
                );
                f = f.exchange().await.unwrap();
                assert_eq!(
                    f.advance(&mut raw_session, &mut NoEntropy).unwrap(),
                    DomainControlFetchProgress::DiscoveredHead(real_id)
                );
                assert_eq!(
                    f.advance(&mut raw_session, &mut NoEntropy).unwrap(),
                    DomainControlFetchProgress::NeedsNetwork(
                        ReplicaDomainControlRequest::Original(real_id)
                    )
                );
                f = f.exchange().await.unwrap();
                f
            },
            async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaStreamScope::DomainControl(DOMAIN).to_canonical_bytes()
                );
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaDomainControlRequest::Head.to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainControlResponse::Head(real_id).to_canonical_bytes(),
                )
                .await;
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaDomainControlRequest::Original(real_id).to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainControlResponse::Genesis(Box::new(real_genesis.clone()))
                        .to_canonical_bytes(),
                )
                .await;
                send.finish().unwrap();
            }
        );
        assert!(matches!(
            wrong_fetch.advance(&mut raw_session, &mut Entropy(0x33)),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::WrongScope
            )))
        ));
        assert!(raw_session.kernel().unwrap().authority(DOMAIN).is_err());

        // 3. Unavailable latches until retry_unavailable, then completes cleanly on retry.
        let unavail_client = link
            .begin_domain_control(raw_session.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap()
            .open()
            .await
            .unwrap();
        let unavail_fetch = unavail_client
            .begin_fetch(
                &raw_session,
                Some(real_id),
                &CanonicalSet::new(vec![real_id]),
            )
            .unwrap();
        let (unavail_fetch_res, ()) = tokio::join!(
            async {
                let mut f = unavail_fetch;
                assert_eq!(
                    f.advance(&mut raw_session, &mut NoEntropy).unwrap(),
                    DomainControlFetchProgress::NeedsNetwork(
                        ReplicaDomainControlRequest::Original(real_id)
                    )
                );
                f = f.exchange().await.unwrap();
                assert_eq!(
                    f.advance(&mut raw_session, &mut NoEntropy).unwrap(),
                    DomainControlFetchProgress::Unavailable(real_id)
                );
                // Latched Unavailable: subsequent advance does NOT re-enter Network phase.
                assert_eq!(
                    f.advance(&mut raw_session, &mut NoEntropy).unwrap(),
                    DomainControlFetchProgress::Unavailable(real_id)
                );
                f.retry_unavailable().unwrap();
                assert_eq!(
                    f.advance(&mut raw_session, &mut NoEntropy).unwrap(),
                    DomainControlFetchProgress::NeedsNetwork(
                        ReplicaDomainControlRequest::Original(real_id)
                    )
                );
                f = f.exchange().await.unwrap();
                assert_eq!(
                    f.advance(&mut raw_session, &mut Entropy(0x34)).unwrap(),
                    DomainControlFetchProgress::Staged(real_id)
                );
                assert_eq!(
                    f.advance(&mut raw_session, &mut Entropy(0x35)).unwrap(),
                    DomainControlFetchProgress::Retained(real_id)
                );
                assert_eq!(
                    f.advance(&mut raw_session, &mut Entropy(0x36)).unwrap(),
                    DomainControlFetchProgress::Complete
                );
                f.finish(&raw_session).unwrap();
            },
            async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaStreamScope::DomainControl(DOMAIN).to_canonical_bytes()
                );
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaDomainControlRequest::Original(real_id).to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainControlResponse::Unavailable.to_canonical_bytes(),
                )
                .await;
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaDomainControlRequest::Original(real_id).to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainControlResponse::Genesis(Box::new(real_genesis.clone()))
                        .to_canonical_bytes(),
                )
                .await;
                assert!(recv.read_to_end(BUDGET).await.unwrap().is_empty());
                send.finish().unwrap();
            }
        );
        let () = unavail_fetch_res;
        assert_eq!(
            raw_session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control(),
            Ok(real_id)
        );

        // 4. Locking the local session cancels an in-flight exchange() immediately.
        {
            let lock_client = link
                .begin_domain_control(raw_session.kernel().unwrap(), DOMAIN, BUDGET)
                .unwrap()
                .open()
                .await
                .unwrap();
            let mut lock_fetch = lock_client.begin_reconcile(&raw_session, None).unwrap();
            assert_eq!(
                lock_fetch
                    .advance(&mut raw_session, &mut NoEntropy)
                    .unwrap(),
                DomainControlFetchProgress::NeedsNetwork(ReplicaDomainControlRequest::Head)
            );
            let (mut lock_srv_send, mut lock_srv_recv) = raw.accept_bi().await.unwrap();
            assert_eq!(
                raw_read(&mut lock_srv_recv, BUDGET).await,
                ReplicaStreamScope::DomainControl(DOMAIN).to_canonical_bytes()
            );
            let (exchange_res, ()) = tokio::join!(lock_fetch.exchange(), async {
                assert_eq!(
                    raw_read(&mut lock_srv_recv, BUDGET).await,
                    ReplicaDomainControlRequest::Head.to_canonical_bytes()
                );
                raw_session.lock().unwrap();
            });
            assert!(matches!(
                exchange_res,
                Err(TransportError::Rule(RuleError::StaleGeneration))
            ));
            let _ = lock_srv_send.finish();
        }
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}
