use local_repository::SqliteRepository;
use peer_transport::{
    DomainControlFetchProgress, DomainConvergenceProgress, DomainSealFetchProgress,
    DomainUserControlFetchProgress, MetadataFetchProgress,
};
use protocol_crypto::{DomainIndexKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::replication::{
    ReplicaDomainControlRequest, ReplicaDomainSealRequest, ReplicaDomainUserControlRequest,
    ReplicaMetadataRequest, ReplicaMetadataScope,
};
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, EndpointId, EntryName, FactId, IntentNonce,
    ResourceId, ResourceKind, SpaceId,
};
use replica_kernel::ControlStatus;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::files::{DirectoryChange, OpenedResourceFact, ResourceFact, ResourceMetadata};
use replica_kernel::replication::{
    ReplicaDomainControlResponse, ReplicaDomainSealResponse, ReplicaDomainUserControlResponse,
};
use replica_kernel::repository::Repository;
use replica_kernel::{
    Appointment, ControlEvidence, ControlEvidenceKey, ControlRecord, Request, SignedRequest,
};

use super::*;

const OTHER_RESOURCE: ResourceId = ResourceId::from_bytes([0xb1; 32]);

fn current(session: &ResourceSession<impl Repository>) -> DomainControlId {
    session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap()
}

fn other_file(
    session: &ResourceSession<impl Repository>,
    actor: &Actor,
    parents: Vec<FactId>,
    seed: u8,
) -> OpenedResourceFact {
    let kernel = session.kernel().unwrap();
    let mut body = file(kernel, actor, parents, seed).body().clone();
    body.resource = OTHER_RESOURCE;
    let secret = kernel
        .open_current_phase_secret(&actor.caller(kernel), DOMAIN, &actor.receiving)
        .unwrap();
    OpenedResourceFact::seal(
        body,
        kernel
            .historical_phase_secret_source(DOMAIN, current(session))
            .unwrap(),
        &secret,
        &actor.device,
        &mut Entropy(seed),
    )
    .unwrap()
}

fn grant_history(
    session: &mut ResourceSession<impl Repository>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    recipient: &Actor,
    policy: DomainControlId,
    seed: u8,
) {
    let caller = owner.caller(session.kernel().unwrap());
    let plan = session
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![recipient.subject.user]),
            IntentNonce::from_bytes([seed; 32]),
        )
        .unwrap();
    let grant = session
        .prepare_history_key_grant_with_stored_secret(&caller, &plan, &mut Entropy(seed + 1))
        .unwrap();
    change(
        session,
        owner,
        manager,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        vec![],
        seed,
    );
}

#[tokio::test]
async fn convergence_retries_each_unavailable_subfetch_without_losing_progress() {
    deadline(async {
        let pair = RawPair::new().await;
        let owner = &pair.actors[0];
        let participant = Actor::new(50, EndpointId::from_bytes([0x50; 32]));
        let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, true);
        let (mut receiver, _) = setup(TestRepository::default(), &pair.actors, 0, true);
        assert_eq!(current(&sender), current(&receiver));
        sender
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(participant.genesis.clone()),
                    expected_user: participant.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0x40),
            )
            .unwrap();
        let fact = file(sender.kernel().unwrap(), owner, vec![], 1);
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x41))
            .unwrap();
        change(
            &mut sender,
            owner,
            &manager,
            DomainChange::SetMember {
                user: participant.subject.user,
                role: Some(Role::Viewer),
            },
            vec![fact.id()],
            0x42,
        );
        let sealed_control = current(&sender);
        rotate(&mut sender, owner, &manager, vec![], 0x43);
        let head = current(&sender);
        let domain_original = |id| {
            let ControlEvidence::DomainControl(record) = sender
                .local_control_evidence(ControlEvidenceKey::Domain(DOMAIN, id))
                .unwrap()
                .unwrap()
            else {
                panic!("expected domain control original");
            };
            ReplicaDomainControlResponse::Control(record)
        };
        let head_original = domain_original(head);
        let sealed_original = domain_original(sealed_control);
        let index = sender
            .local_history_seal_index(DOMAIN, sealed_control)
            .unwrap()
            .unwrap();
        let caller = owner.caller(receiver.kernel().unwrap());
        receiver
            .cache_local_private_key(&caller, &owner.receiving, &mut Entropy(0x44))
            .unwrap();

        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
        let mut work = link
            .begin_domain_convergence(&receiver, DOMAIN, None, BUDGET)
            .unwrap();
        assert!(matches!(
            work.retry_unavailable(),
            Err(TransportError::WrongProtocol)
        ));
        assert_eq!(
            work.advance(&mut receiver, &caller, &mut NoEntropy)
                .unwrap(),
            DomainConvergenceProgress::OpeningDomainControl
        );
        let (opened, (control_send, control_recv)) = tokio::join!(work.exchange(), async {
            let (send, mut recv) = raw.accept_bi().await.unwrap();
            assert_eq!(
                raw_read(&mut recv, BUDGET).await,
                ReplicaStreamScope::DomainControl(DOMAIN).to_canonical_bytes()
            );
            (send, recv)
        });
        let mut work = opened.unwrap();
        let index_request = ReplicaDomainSealRequest::Index(sealed_control);
        let participant_request =
            ReplicaDomainUserControlRequest::Original(participant.genesis.id());

        let ((), (), latches) = tokio::join!(
            async {
                let (mut send, mut recv) = (control_send, control_recv);
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaDomainControlRequest::Head.to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainControlResponse::Head(head).to_canonical_bytes(),
                )
                .await;
                for response in [ReplicaDomainControlResponse::Unavailable, head_original] {
                    assert_eq!(
                        raw_read(&mut recv, BUDGET).await,
                        ReplicaDomainControlRequest::Original(head).to_canonical_bytes()
                    );
                    raw_write(&mut send, &response.to_canonical_bytes()).await;
                }
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaDomainControlRequest::Original(sealed_control).to_canonical_bytes()
                );
                raw_write(&mut send, &sealed_original.to_canonical_bytes()).await;
                assert!(recv.read_to_end(BUDGET).await.unwrap().is_empty());
                send.finish().unwrap();
            },
            async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaStreamScope::DomainUserControl {
                        domain: DOMAIN,
                        user: participant.subject.user,
                    }
                    .to_canonical_bytes()
                );
                for response in [
                    ReplicaDomainUserControlResponse::Unavailable,
                    ReplicaDomainUserControlResponse::Genesis(Box::new(
                        participant.genesis.clone(),
                    )),
                ] {
                    assert_eq!(
                        raw_read(&mut recv, BUDGET).await,
                        participant_request.to_canonical_bytes()
                    );
                    raw_write(&mut send, &response.to_canonical_bytes()).await;
                }
                assert!(recv.read_to_end(BUDGET).await.unwrap().is_empty());
                send.finish().unwrap();

                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaStreamScope::DomainSeal(DOMAIN).to_canonical_bytes()
                );
                for response in [
                    ReplicaDomainSealResponse::Unavailable,
                    ReplicaDomainSealResponse::Index(Box::new(index)),
                ] {
                    assert_eq!(
                        raw_read(&mut recv, BUDGET).await,
                        index_request.to_canonical_bytes()
                    );
                    raw_write(&mut send, &response.to_canonical_bytes()).await;
                }
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaDomainSealRequest::Fact {
                        control: sealed_control,
                        fact: fact.id(),
                    }
                    .to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainSealResponse::Fact(Box::new(fact.original().clone()))
                        .to_canonical_bytes(),
                )
                .await;
                assert!(recv.read_to_end(BUDGET).await.unwrap().is_empty());
                send.finish().unwrap();
            },
            async {
                let mut latches = Vec::new();
                loop {
                    let step = work
                        .advance(&mut receiver, &caller, &mut Entropy(0x45))
                        .unwrap();
                    let retried = match &step {
                        DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::Unavailable(id),
                        ) => Some(DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::NeedsNetwork(
                                ReplicaDomainControlRequest::Original(*id),
                            ),
                        )),
                        DomainConvergenceProgress::UserControl {
                            user,
                            control,
                            progress: DomainUserControlFetchProgress::Unavailable(id),
                        } => Some(DomainConvergenceProgress::UserControl {
                            user: *user,
                            control: *control,
                            progress: DomainUserControlFetchProgress::NeedsNetwork(
                                ReplicaDomainUserControlRequest::Original(*id),
                            ),
                        }),
                        DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(
                            request,
                        )) => Some(DomainConvergenceProgress::Seal(
                            DomainSealFetchProgress::NeedsNetwork(*request),
                        )),
                        _ => None,
                    };
                    if let Some(retried) = retried {
                        for _ in 0..2 {
                            assert_eq!(
                                work.advance(&mut receiver, &caller, &mut NoEntropy)
                                    .unwrap(),
                                step
                            );
                        }
                        work.retry_unavailable().unwrap();
                        assert!(matches!(
                            work.retry_unavailable(),
                            Err(TransportError::WrongProtocol)
                        ));
                        assert_eq!(
                            work.advance(&mut receiver, &caller, &mut NoEntropy)
                                .unwrap(),
                            retried
                        );
                        latches.push(step);
                        work = work.exchange().await.unwrap();
                        continue;
                    }
                    match step {
                        DomainConvergenceProgress::OpeningDomainControl
                        | DomainConvergenceProgress::OpeningUserControl { .. }
                        | DomainConvergenceProgress::OpeningSeal(_)
                        | DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::NeedUserControl { .. }
                            | DomainControlFetchProgress::NeedsNetwork(_),
                        )
                        | DomainConvergenceProgress::UserControl {
                            progress: DomainUserControlFetchProgress::NeedsNetwork(_),
                            ..
                        }
                        | DomainConvergenceProgress::Seal(DomainSealFetchProgress::NeedsNetwork(
                            _,
                        )) => work = work.exchange().await.unwrap(),
                        DomainConvergenceProgress::UserControl {
                            progress: DomainUserControlFetchProgress::HeadsUnavailable,
                            ..
                        } => panic!("unexpected heads request"),
                        DomainConvergenceProgress::Complete => break,
                        _ => {}
                    }
                }
                latches
            },
        );
        assert_eq!(
            latches,
            vec![
                DomainConvergenceProgress::DomainControl(DomainControlFetchProgress::Unavailable(
                    head,
                )),
                DomainConvergenceProgress::UserControl {
                    user: participant.subject.user,
                    control: participant.genesis.id(),
                    progress: DomainUserControlFetchProgress::Unavailable(participant.genesis.id()),
                },
                DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(
                    index_request,
                )),
            ]
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
        assert_eq!(
            receiver
                .local_history_seal_index(DOMAIN, sealed_control)
                .unwrap(),
            Some(
                sender
                    .local_history_seal_index(DOMAIN, sealed_control)
                    .unwrap()
                    .unwrap()
            )
        );
        receiver.open_crypto_ready(&caller, DOMAIN).unwrap();
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn convergence_bootstraps_controls_keys_seals_and_file_history_over_udp_and_sqlite() {
    deadline(async {
        let pair = Pair::new().await;
        let alice = &pair.actors[0];
        let carol = &pair.actors[1];
        let bob = Actor::new(50, EndpointId::from_bytes([0x50; 32]));
        let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, false);
        sender
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(bob.genesis.clone()),
                    expected_user: bob.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0x40),
            )
            .unwrap();
        let genesis = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .domain_index_binding()
            .genesis;
        let first_policy = current(&sender);
        let root = file(sender.kernel().unwrap(), alice, vec![], 1);
        let child = (2..=u8::MAX)
            .map(|seed| file(sender.kernel().unwrap(), alice, vec![root.id()], seed))
            .find(|fact| fact.id() < root.id())
            .expect("fixture needs a child sorted before its parent");
        let other_root = other_file(&sender, alice, vec![], 3);
        for fact in [&root, &child, &other_root] {
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x41))
                .unwrap();
        }
        change(
            &mut sender,
            alice,
            &manager,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Viewer),
            },
            vec![root.id(), child.id(), other_root.id()],
            0x42,
        );
        let first_seal = current(&sender);
        rotate(&mut sender, alice, &manager, vec![], 0x43);
        let second_policy = current(&sender);
        let middle = file(sender.kernel().unwrap(), alice, vec![child.id()], 4);
        let other_middle = other_file(&sender, alice, vec![other_root.id()], 5);
        for fact in [&middle, &other_middle] {
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x44))
                .unwrap();
        }
        change(
            &mut sender,
            alice,
            &manager,
            DomainChange::SetMember {
                user: carol.subject.user,
                role: Some(Role::Viewer),
            },
            vec![middle.id(), other_middle.id()],
            0x45,
        );
        let second_seal = current(&sender);
        rotate(&mut sender, alice, &manager, vec![], 0x46);
        grant_history(&mut sender, alice, &manager, carol, first_policy, 0x47);
        grant_history(&mut sender, alice, &manager, carol, second_policy, 0x49);
        let latest = file(sender.kernel().unwrap(), alice, vec![middle.id()], 6);
        sender
            .retain_history_candidate(latest.original(), &mut Entropy(0x4b))
            .unwrap();

        let scratch = Scratch::new();
        let path = scratch.0.join("convergence.sqlite");
        let mut receiver = ResourceSession::create(
            SqliteRepository::create(&path).unwrap(),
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
        let caller = carol.caller(receiver.kernel().unwrap());
        receiver
            .cache_local_private_key(&caller, &carol.receiving, &mut Entropy(0x52))
            .unwrap();
        assert!(receiver.kernel().unwrap().authority(DOMAIN).is_err());
        assert!(
            receiver
                .kernel()
                .unwrap()
                .identity(bob.subject.user)
                .is_err()
        );

        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;

        let mut work = b
            .begin_domain_convergence(&receiver, DOMAIN, Some(genesis), BUDGET)
            .unwrap();
        assert_eq!(
            work.advance(&mut receiver, &caller, &mut Entropy(0x53))
                .unwrap(),
            DomainConvergenceProgress::OpeningDomainControl
        );
        let (work, incoming) = tokio::join!(work.exchange(), a.accept_replica());
        let mut work = work.unwrap();
        let ReplicaIncoming::DomainControl(incoming) = incoming.unwrap() else {
            panic!("expected domain control stream");
        };
        let domain_server = incoming.qualify(&sender).unwrap();
        let (domain_result, secondary_result, client_result) = tokio::join!(
            async {
                let mut server = domain_server;
                while let Some(request) = server.receive().await.unwrap() {
                    let mut reply = request.prepare_reply(&sender).unwrap();
                    server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                }
            },
            async {
                let ReplicaIncoming::DomainUserControl(incoming) =
                    a.accept_replica().await.unwrap()
                else {
                    panic!("expected participant control stream");
                };
                assert_eq!(incoming.user(), bob.subject.user);
                let mut server = incoming.qualify(&sender).unwrap();
                while let Some(request) = server.receive().await.unwrap() {
                    let mut reply = request.prepare_reply(&sender).unwrap();
                    server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                }
                let mut seals = Vec::new();
                for expected in [first_seal, second_seal] {
                    let ReplicaIncoming::DomainSeal(incoming) = a.accept_replica().await.unwrap()
                    else {
                        panic!("expected domain seal stream");
                    };
                    let mut server = incoming.qualify(&sender).unwrap();
                    while let Some(request) = server.receive().await.unwrap() {
                        assert_eq!(request.command().control(), expected);
                        seals.push(request.command());
                        let mut reply = request.prepare_reply(&sender).unwrap();
                        server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                    }
                }
                let ReplicaIncoming::Metadata(incoming) = a.accept_replica().await.unwrap() else {
                    panic!("expected metadata stream");
                };
                let mut server = incoming.qualify(&sender, &[]).unwrap();
                while let Some(request) = server.receive().await.unwrap() {
                    let mut reply = request.prepare_reply(&sender).unwrap();
                    server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                }
                seals
            },
            async {
                let mut progress = vec![DomainConvergenceProgress::OpeningDomainControl];
                loop {
                    let step = work
                        .advance(&mut receiver, &caller, &mut Entropy(0x53))
                        .unwrap();
                    match &step {
                        DomainConvergenceProgress::OpeningDomainControl
                        | DomainConvergenceProgress::OpeningUserControl { .. }
                        | DomainConvergenceProgress::OpeningSeal(_)
                        | DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::NeedUserControl { .. }
                            | DomainControlFetchProgress::NeedsNetwork(_),
                        )
                        | DomainConvergenceProgress::UserControl {
                            progress: DomainUserControlFetchProgress::NeedsNetwork(_),
                            ..
                        }
                        | DomainConvergenceProgress::Seal(DomainSealFetchProgress::NeedsNetwork(
                            _,
                        )) => {
                            progress.push(step);
                            work = work.exchange().await.unwrap();
                        }
                        DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::Unavailable(_),
                        )
                        | DomainConvergenceProgress::UserControl {
                            progress:
                                DomainUserControlFetchProgress::HeadsUnavailable
                                | DomainUserControlFetchProgress::Unavailable(_),
                            ..
                        }
                        | DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(
                            _,
                        )) => panic!("unexpected unavailable response: {step:?}"),
                        DomainConvergenceProgress::FirstMaterialPass(result) => {
                            let authority = receiver.kernel().unwrap().authority(DOMAIN).unwrap();
                            assert_eq!(authority.status(), ControlStatus::WaitingSeal);
                            assert_eq!(
                                authority.can_read(carol.subject.user),
                                Err(RuleError::NotAuthorized)
                            );
                            assert_eq!(result.cached_phase_secrets.len(), 3);
                            assert!(result.cached_domain_index.is_none());
                            progress.push(step);
                        }
                        DomainConvergenceProgress::SecondMaterialPass(result) => {
                            assert!(result.cached_domain_index.is_some());
                            progress.push(step);
                        }
                        DomainConvergenceProgress::Complete => {
                            progress.push(step);
                            break;
                        }
                        _ => progress.push(step),
                    }
                }
                receiver.open_crypto_ready(&caller, DOMAIN).unwrap();
                let again = receiver
                    .reconcile_domain_materials(&caller, DOMAIN, &mut NoEntropy)
                    .unwrap();
                assert_eq!(again.existing_phase_secrets.len(), 3);
                assert!(again.existing_domain_index.is_some());
                assert!(again.cached_phase_secrets.is_empty());
                assert!(again.cached_domain_index.is_none());

                let scope = ReplicaMetadataScope::Inventory {
                    target: target(),
                    kind: ResourceKind::File,
                };
                let client = b
                    .begin_metadata(receiver.kernel().unwrap(), scope, BUDGET)
                    .unwrap()
                    .open()
                    .await
                    .unwrap();
                let mut fetch = client.begin_reconcile(&receiver, &[]).unwrap();
                let mut metadata_requests = Vec::new();
                loop {
                    match fetch.advance(&mut receiver, &mut Entropy(0x54)).unwrap() {
                        MetadataFetchProgress::NeedsNetwork(request) => {
                            metadata_requests.push(request);
                            fetch = fetch.exchange().await.unwrap();
                        }
                        MetadataFetchProgress::Unavailable(id) => {
                            panic!("metadata unavailable: {id:?}")
                        }
                        MetadataFetchProgress::Complete => break,
                        _ => {}
                    }
                }
                fetch.finish(&receiver).unwrap();
                (progress, metadata_requests)
            },
        );
        let () = domain_result;
        let seals = secondary_result;
        let (progress, metadata_requests) = client_result;
        assert!(progress.contains(&DomainConvergenceProgress::DomainControl(
            DomainControlFetchProgress::NeedUserControl {
                user: bob.subject.user,
                control: bob.genesis.id(),
            }
        )));
        let settled = progress
            .iter()
            .filter_map(|step| match step {
                DomainConvergenceProgress::Seal(DomainSealFetchProgress::Settled(id))
                    if *id == first_seal || *id == second_seal =>
                {
                    Some(*id)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(settled, vec![first_seal, second_seal]);
        assert_eq!(seals.len(), 7);
        assert!(metadata_requests.contains(&ReplicaMetadataRequest::Fact(latest.id())));
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 6);
        drop(receiver.into_repository());
        let reopened = ResourceSession::open(
            SqliteRepository::open(&path).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x55),
        )
        .unwrap();
        let kernel = reopened.kernel().unwrap();
        let caller = carol.caller(kernel);
        reopened.open_crypto_ready(&caller, DOMAIN).unwrap();
        for (resource, expected) in [
            (
                RESOURCE,
                vec![root.id(), child.id(), middle.id(), latest.id()],
            ),
            (OTHER_RESOURCE, vec![other_root.id(), other_middle.id()]),
        ] {
            let read = kernel.open_read(&caller, DOMAIN, resource, &[]).unwrap();
            assert_eq!(kernel.file_history(&read).unwrap().versions(), &expected);
        }
        assert_eq!(
            kernel.identity(bob.subject.user).unwrap().current_control(),
            Ok(bob.genesis.id())
        );
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

fn domain_change<R: Repository>(
    session: &mut ResourceSession<R>,
    domain: AccessDomainId,
    owner: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    facts: Vec<FactId>,
    nonce: u8,
) -> DomainControlId {
    let kernel = session.kernel().unwrap();
    let authority = kernel.authority(domain).unwrap();
    let evidence = kernel
        .history_seal_index(domain, &CanonicalSet::new(facts))
        .unwrap();
    let record = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::Domain(domain),
                predecessor: authority.current_control().unwrap(),
                term: authority.manager().unwrap().term,
                requester: reference(kernel, owner),
                nonce: IntentNonce::from_bytes([nonce; 32]),
                action: DomainProposal {
                    change,
                    seal: evidence.commitment(),
                },
            },
            &owner.device,
        )
        .unwrap(),
        reference(kernel, owner),
        manager,
    )
    .unwrap();
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(nonce),
        )
        .unwrap();
    session
        .finish_domain(domain, id, &evidence, &mut Entropy(nonce))
        .unwrap();
    id
}

#[tokio::test]
async fn convergence_discovers_sealed_space_root_and_header_without_extra_streams() {
    deadline(async {
        let pair = Pair::new().await;
        let alice = &pair.actors[0];
        let carol = &pair.actors[1];
        let space = SpaceId::from_bytes([0x99; 32]);
        let domain = space.default_domain();
        let root = space.root_ref();
        let space_name = EntryName::new("Team Space").unwrap();

        let mut sender = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        let mut receiver = ResourceSession::create(
            TestRepository::default(),
            STORE,
            store_key(),
            &mut Entropy(0xe0),
        )
        .unwrap();
        for actor in &pair.actors {
            for session in [&mut sender, &mut receiver] {
                session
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
        }

        let manager =
            ManagementSigningKey::generate(ControlScope::Domain(domain), &mut Entropy(0xd0))
                .unwrap();
        let index_key = DomainIndexKey::from_bytes(domain, [0x31; 32]);
        let owner_ref = reference(sender.kernel().unwrap(), alice);
        let genesis = DomainGenesis::sign(
            domain,
            owner_ref,
            Appointment::new(0, alice.subject, &manager).unwrap(),
            owner_ref,
            index_key.commitment(),
            IntentNonce::from_bytes([0x11; 32]),
            &alice.device,
        )
        .unwrap();
        let genesis_id = genesis.id();
        sender
            .apply_control(
                ControlTransition::CreateDomain(Box::new(genesis)),
                &mut Entropy(0xf2),
            )
            .unwrap();

        // Phase 1 rotation for owner only.
        let prepared = {
            let kernel = sender.kernel().unwrap();
            kernel
                .prepare_key_distribution(
                    &alice.caller(kernel),
                    domain,
                    PROFILE,
                    IntentNonce::from_bytes([0x21; 32]),
                    &index_key,
                    &mut Entropy(0x21),
                )
                .unwrap()
        };
        let first_policy = domain_change(
            &mut sender,
            domain,
            alice,
            &manager,
            DomainChange::RotateSecret {
                distribution: Box::new(prepared.distribution().clone()),
            },
            vec![],
            0x21,
        );
        sender
            .cache_current_phase_secret(
                &alice.caller(sender.kernel().unwrap()),
                domain,
                &alice.receiving,
                &mut Entropy(0x22),
            )
            .unwrap();

        // Seal InitializeSpace on space.root_ref() under phase 1.
        let init_fact = {
            let kernel = sender.kernel().unwrap();
            let caller = alice.caller(kernel);
            let body = ResourceFact {
                domain,
                resource: root.resource,
                profile: PROFILE,
                author: owner_ref,
                policy: first_policy,
                parents: CanonicalSet::new(Vec::new()),
                metadata: ResourceMetadata::Directory(DirectoryChange::InitializeSpace {
                    space,
                    name: space_name.clone(),
                    write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
                }),
                write_grant: None,
            };
            let secret = kernel
                .open_current_phase_secret(&caller, domain, &alice.receiving)
                .unwrap();
            OpenedResourceFact::seal(
                body,
                kernel
                    .historical_phase_secret_source(domain, first_policy)
                    .unwrap(),
                &secret,
                &alice.device,
                &mut Entropy(0x31),
            )
            .unwrap()
        };
        sender
            .retain_history_candidate(init_fact.original(), &mut Entropy(0x32))
            .unwrap();

        // Admit Carol while sealing [init_fact.id()], rotate to phase 2, and grant phase 1 history.
        let member_seal = domain_change(
            &mut sender,
            domain,
            alice,
            &manager,
            DomainChange::SetMember {
                user: carol.subject.user,
                role: Some(Role::Viewer),
            },
            vec![init_fact.id()],
            0x41,
        );
        let prepared2 = {
            let kernel = sender.kernel().unwrap();
            kernel
                .prepare_key_distribution(
                    &alice.caller(kernel),
                    domain,
                    PROFILE,
                    IntentNonce::from_bytes([0x42; 32]),
                    &index_key,
                    &mut Entropy(0x42),
                )
                .unwrap()
        };
        domain_change(
            &mut sender,
            domain,
            alice,
            &manager,
            DomainChange::RotateSecret {
                distribution: Box::new(prepared2.distribution().clone()),
            },
            vec![],
            0x42,
        );
        let grant = {
            let kernel = sender.kernel().unwrap();
            let caller = alice.caller(kernel);
            let plan = kernel
                .plan_history_key_grant(
                    &caller,
                    domain,
                    first_policy,
                    &CanonicalSet::new(vec![carol.subject.user]),
                    IntentNonce::from_bytes([0x43; 32]),
                )
                .unwrap();
            sender
                .prepare_history_key_grant_with_stored_secret(&caller, &plan, &mut Entropy(0x44))
                .unwrap()
        };
        domain_change(
            &mut sender,
            domain,
            alice,
            &manager,
            DomainChange::GrantHistory {
                grant: Box::new(grant),
            },
            vec![],
            0x43,
        );

        let caller = carol.caller(receiver.kernel().unwrap());
        receiver
            .cache_local_private_key(&caller, &carol.receiving, &mut Entropy(0x52))
            .unwrap();
        assert!(receiver.kernel().unwrap().authority(domain).is_err());

        let [(a, wa), (b, wb)] = pair.connect().await;
        let wa = tokio::spawn(wa);
        let wb = tokio::spawn(wb);
        let [a, b] = authenticate(
            [a, b],
            &pair.actors,
            [sender.kernel().unwrap(), receiver.kernel().unwrap()],
        )
        .await;

        let mut work = b
            .begin_domain_convergence(&receiver, domain, Some(genesis_id), BUDGET)
            .unwrap();
        assert_eq!(
            work.advance(&mut receiver, &caller, &mut Entropy(0x53))
                .unwrap(),
            DomainConvergenceProgress::OpeningDomainControl
        );
        let (work, incoming) = tokio::join!(work.exchange(), a.accept_replica());
        let mut work = work.unwrap();
        let ReplicaIncoming::DomainControl(incoming) = incoming.unwrap() else {
            panic!("expected domain control stream");
        };
        let domain_server = incoming.qualify(&sender).unwrap();

        let ((), (), ()) = tokio::join!(
            async {
                let mut server = domain_server;
                while let Some(request) = server.receive().await.unwrap() {
                    let mut reply = request.prepare_reply(&sender).unwrap();
                    server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                }
            },
            async {
                let ReplicaIncoming::DomainSeal(incoming) = a.accept_replica().await.unwrap()
                else {
                    panic!("expected domain seal stream");
                };
                let mut server = incoming.qualify(&sender).unwrap();
                while let Some(request) = server.receive().await.unwrap() {
                    assert_eq!(request.command().control(), member_seal);
                    let mut reply = request.prepare_reply(&sender).unwrap();
                    server = poll_fn(|cx| reply.poll_send(&sender, cx)).await.unwrap();
                }
            },
            async {
                loop {
                    let step = work
                        .advance(&mut receiver, &caller, &mut Entropy(0x54))
                        .unwrap();
                    match step {
                        DomainConvergenceProgress::OpeningDomainControl
                        | DomainConvergenceProgress::OpeningUserControl { .. }
                        | DomainConvergenceProgress::OpeningSeal(_)
                        | DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::NeedUserControl { .. }
                            | DomainControlFetchProgress::NeedsNetwork(_),
                        )
                        | DomainConvergenceProgress::UserControl {
                            progress: DomainUserControlFetchProgress::NeedsNetwork(_),
                            ..
                        }
                        | DomainConvergenceProgress::Seal(DomainSealFetchProgress::NeedsNetwork(
                            _,
                        )) => work = work.exchange().await.unwrap(),
                        DomainConvergenceProgress::DomainControl(
                            DomainControlFetchProgress::Unavailable(_),
                        )
                        | DomainConvergenceProgress::UserControl {
                            progress:
                                DomainUserControlFetchProgress::HeadsUnavailable
                                | DomainUserControlFetchProgress::Unavailable(_),
                            ..
                        }
                        | DomainConvergenceProgress::Seal(DomainSealFetchProgress::Unavailable(
                            _,
                        )) => panic!("unexpected unavailable response: {step:?}"),
                        DomainConvergenceProgress::Complete => break,
                        _ => {}
                    }
                }
            }
        );

        receiver.open_crypto_ready(&caller, domain).unwrap();
        let kernel = receiver.kernel().unwrap();
        assert_eq!(kernel.space_root(&caller, domain).unwrap(), Some(root));
        let handle = kernel
            .open_read(&caller, domain, root.resource, &[])
            .unwrap();
        let view = kernel.directory_view(&handle).unwrap();
        let header = view.space().expect("space header must be discovered");
        assert_eq!(header.space(), space);
        assert_eq!(
            header.names().values().collect::<Vec<_>>(),
            vec![&space_name]
        );

        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}
