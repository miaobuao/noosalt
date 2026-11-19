use std::cell::Cell;
use std::rc::Rc;

use peer_transport::{DomainSealClient, DomainSealFetchProgress, DomainSealServer};
use peer_workflows::IntentError;
use protocol_crypto::{DeviceSigner, DeviceSigningKey, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::replication::ReplicaDomainSealRequest;
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    CanonicalSet, DomainControlId, EndpointId, FactId, IntentNonce, LocalRecordId,
};
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::replication::ReplicaDomainSealResponse;
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{Appointment, ControlRecord, Request, SignedRequest, Subject};

use super::*;

fn pending_fixture(
    actors: &[Actor; 2],
) -> (
    Session,
    DomainControlId,
    HistorySealIndex,
    Vec<SignedResourceFact>,
) {
    let (mut source, manager) = setup(TestRepository::default(), actors, 0, true);
    let (mut receiver, _) = setup(TestRepository::default(), actors, 0, true);
    let first = file(source.kernel().unwrap(), &actors[0], vec![], 1);
    let second = file(source.kernel().unwrap(), &actors[0], vec![first.id()], 2);
    for fact in [&first, &second] {
        source
            .retain_history_candidate(fact.original(), &mut Entropy(0x71))
            .unwrap();
    }
    let kernel = source.kernel().unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    let index = kernel
        .history_seal_index(DOMAIN, &CanonicalSet::new(vec![first.id(), second.id()]))
        .unwrap();
    let record = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: authority.current_control().unwrap(),
                term: authority.manager().unwrap().term,
                requester: reference(kernel, &actors[0]),
                nonce: IntentNonce::from_bytes([0x72; 32]),
                action: DomainProposal {
                    change: DomainChange::Seal,
                    seal: index.commitment(),
                },
            },
            &actors[0].device,
        )
        .unwrap(),
        reference(kernel, &actors[0]),
        &manager,
    )
    .unwrap();
    let control = DomainControlId::from_object_id(record.object_id());
    receiver
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x73),
        )
        .unwrap();
    (
        receiver,
        control,
        index,
        vec![first.original().clone(), second.original().clone()],
    )
}

async fn open<'c, A: Repository, B: Repository>(
    server_link: &'c DeviceConnection,
    client_link: &'c DeviceConnection,
    sender: &ResourceSession<A>,
    receiver: &ResourceSession<B>,
) -> (DomainSealServer<'c>, DomainSealClient<'c>) {
    let opening = client_link
        .begin_domain_seal(receiver.kernel().unwrap(), DOMAIN, BUDGET)
        .unwrap();
    let (client, incoming) = tokio::join!(opening.open(), server_link.accept_replica());
    let ReplicaIncoming::DomainSeal(incoming) = incoming.unwrap() else {
        panic!("expected domain seal stream");
    };
    assert_eq!(incoming.domain(), DOMAIN);
    (incoming.qualify(sender).unwrap(), client.unwrap())
}

async fn exchange<'c, R: Repository>(
    sender: &ResourceSession<R>,
    server: DomainSealServer<'c>,
    client: DomainSealClient<'c>,
    command: ReplicaDomainSealRequest,
) -> (
    DomainSealServer<'c>,
    DomainSealClient<'c>,
    ReplicaDomainSealResponse,
) {
    let (server, client) = tokio::join!(
        async {
            let request = server.receive().await.unwrap().unwrap();
            assert_eq!(request.command(), command);
            let mut reply = request.prepare_reply(sender).unwrap();
            poll_fn(|cx| reply.poll_send(sender, cx)).await.unwrap()
        },
        client.exchange(command)
    );
    let (client, response) = client.unwrap();
    (server, client, response)
}

#[tokio::test]
async fn fetch_rejects_wrong_evidence_and_retries_unavailable_over_udp() {
    deadline(async {
        let pair = RawPair::new().await;
        let (mut receiver, control, index, originals) = pending_fixture(&pair.actors);
        let (transport, watcher, raw) = pair.connect().await;
        let watcher = tokio::spawn(watcher);
        let link =
            authenticate_raw(transport, &raw, &pair.actors, receiver.kernel().unwrap()).await;
        let index_request = ReplicaDomainSealRequest::Index(control);

        let client = link
            .begin_domain_seal(receiver.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap()
            .open()
            .await
            .unwrap();
        let mut fetch = client.begin(&receiver, DOMAIN, control).unwrap();
        assert_eq!(
            fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
            DomainSealFetchProgress::NeedsNetwork(index_request)
        );
        let (fetch, ()) = tokio::join!(fetch.exchange(), async {
            let (mut send, mut recv) = raw.accept_bi().await.unwrap();
            assert_eq!(
                raw_read(&mut recv, BUDGET).await,
                ReplicaStreamScope::DomainSeal(DOMAIN).to_canonical_bytes()
            );
            assert_eq!(
                raw_read(&mut recv, BUDGET).await,
                index_request.to_canonical_bytes()
            );
            raw_write(
                &mut send,
                &ReplicaDomainSealResponse::Index(Box::new(HistorySealIndex::empty(DOMAIN)))
                    .to_canonical_bytes(),
            )
            .await;
            send.finish().unwrap();
        });
        let mut fetch = fetch.unwrap();
        assert!(matches!(
            fetch.advance(&mut receiver, &mut NoEntropy),
            Err(TransportError::Service(IntentError::Rule(
                RuleError::NonClosedSeal
            )))
        ));
        drop(fetch);
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);

        let client = link
            .begin_domain_seal(receiver.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap()
            .open()
            .await
            .unwrap();
        let mut fetch = client.begin(&receiver, DOMAIN, control).unwrap();
        let (result, ()) = tokio::join!(
            async {
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    DomainSealFetchProgress::NeedsNetwork(index_request)
                );
                let mut fetch = fetch.exchange().await.unwrap();
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    DomainSealFetchProgress::ReceivedIndex(control)
                );
                assert!(matches!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    DomainSealFetchProgress::NeedsNetwork(ReplicaDomainSealRequest::Fact { .. })
                ));
                fetch.exchange().await
            },
            async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaStreamScope::DomainSeal(DOMAIN).to_canonical_bytes()
                );
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    index_request.to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainSealResponse::Index(Box::new(index.clone())).to_canonical_bytes(),
                )
                .await;
                let request = ReplicaDomainSealRequest::from_canonical_bytes(
                    &raw_read(&mut recv, BUDGET).await,
                )
                .unwrap();
                let ReplicaDomainSealRequest::Fact { fact, .. } = request else {
                    panic!("expected fact request");
                };
                let wrong = originals
                    .iter()
                    .find(|original| original.id() != fact)
                    .unwrap();
                raw_write(
                    &mut send,
                    &ReplicaDomainSealResponse::Fact(Box::new(wrong.clone())).to_canonical_bytes(),
                )
                .await;
                send.finish().unwrap();
            }
        );
        assert!(matches!(result, Err(TransportError::UnexpectedReply)));
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);

        let client = link
            .begin_domain_seal(receiver.kernel().unwrap(), DOMAIN, BUDGET)
            .unwrap()
            .open()
            .await
            .unwrap();
        let mut fetch = client.begin(&receiver, DOMAIN, control).unwrap();
        let (steps, ()) = tokio::join!(
            async {
                assert_eq!(
                    fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                    DomainSealFetchProgress::NeedsNetwork(index_request)
                );
                fetch = fetch.exchange().await.unwrap();
                for _ in 0..2 {
                    assert_eq!(
                        fetch.advance(&mut receiver, &mut NoEntropy).unwrap(),
                        DomainSealFetchProgress::Unavailable(index_request)
                    );
                }
                fetch.retry_unavailable().unwrap();
                let mut steps = Vec::new();
                loop {
                    let step = fetch.advance(&mut receiver, &mut Entropy(0x74)).unwrap();
                    steps.push(step);
                    match step {
                        DomainSealFetchProgress::NeedsNetwork(_) => {
                            fetch = fetch.exchange().await.unwrap();
                        }
                        DomainSealFetchProgress::Unavailable(_) => panic!("unexpected unavailable"),
                        DomainSealFetchProgress::Complete => {
                            fetch.finish(&receiver).unwrap();
                            break;
                        }
                        _ => {}
                    }
                }
                steps
            },
            async {
                let (mut send, mut recv) = raw.accept_bi().await.unwrap();
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    ReplicaStreamScope::DomainSeal(DOMAIN).to_canonical_bytes()
                );
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    index_request.to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainSealResponse::Unavailable.to_canonical_bytes(),
                )
                .await;
                assert_eq!(
                    raw_read(&mut recv, BUDGET).await,
                    index_request.to_canonical_bytes()
                );
                raw_write(
                    &mut send,
                    &ReplicaDomainSealResponse::Index(Box::new(index.clone())).to_canonical_bytes(),
                )
                .await;
                for _ in &originals {
                    let request = ReplicaDomainSealRequest::from_canonical_bytes(
                        &raw_read(&mut recv, BUDGET).await,
                    )
                    .unwrap();
                    let ReplicaDomainSealRequest::Fact {
                        control: requested,
                        fact,
                    } = request
                    else {
                        panic!("expected fact request");
                    };
                    assert_eq!(requested, control);
                    let original = originals
                        .iter()
                        .find(|original| original.id() == fact)
                        .unwrap();
                    raw_write(
                        &mut send,
                        &ReplicaDomainSealResponse::Fact(Box::new(original.clone()))
                            .to_canonical_bytes(),
                    )
                    .await;
                }
                send.finish().unwrap();
                assert!(recv.read_to_end(BUDGET).await.unwrap().is_empty());
            }
        );
        assert!(steps.contains(&DomainSealFetchProgress::Settled(control)));
        assert_eq!(steps.last(), Some(&DomainSealFetchProgress::Complete));
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 2);
        assert_eq!(
            receiver.local_history_seal_index(DOMAIN, control).unwrap(),
            Some(index)
        );
        drop(link);
        watcher.await.unwrap();
    })
    .await;
}

fn grant_history(
    sender: &mut Session,
    owner: &Actor,
    manager: &ManagementSigningKey,
    recipient: &Actor,
    policy: DomainControlId,
) {
    let caller = owner.caller(sender.kernel().unwrap());
    let plan = sender
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![recipient.subject.user]),
            IntentNonce::from_bytes([0x78; 32]),
        )
        .unwrap();
    let grant = sender
        .prepare_history_key_grant_with_stored_secret(&caller, &plan, &mut Entropy(0x79))
        .unwrap();
    change(
        sender,
        owner,
        manager,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        vec![],
        0x7a,
    );
}

#[tokio::test]
async fn mixed_phase_seal_never_discloses_partial_membership_over_udp() {
    deadline(async {
        let pair = Pair::new().await;
        let alice = &pair.actors[0];
        let bob = &pair.actors[1];
        let (mut sender, manager) = setup(TestRepository::default(), &pair.actors, 0, false);
        let first_policy = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        let first = file(sender.kernel().unwrap(), alice, vec![], 1);
        sender
            .retain_history_candidate(first.original(), &mut Entropy(0x70))
            .unwrap();
        rotate(&mut sender, alice, &manager, vec![first.id()], 0x71);
        let first_seal = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        let second = file(sender.kernel().unwrap(), alice, vec![first.id()], 2);
        sender
            .retain_history_candidate(second.original(), &mut Entropy(0x72))
            .unwrap();
        change(
            &mut sender,
            alice,
            &manager,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Viewer),
            },
            vec![second.id()],
            0x73,
        );
        rotate(&mut sender, alice, &manager, vec![], 0x74);
        let shared = file(sender.kernel().unwrap(), alice, vec![second.id()], 3);
        sender
            .retain_history_candidate(shared.original(), &mut Entropy(0x75))
            .unwrap();
        change(
            &mut sender,
            alice,
            &manager,
            DomainChange::Seal,
            vec![first.id(), second.id(), shared.id()],
            0x76,
        );
        let mixed = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();
        grant_history(&mut sender, alice, &manager, bob, first_policy);
        change(
            &mut sender,
            alice,
            &manager,
            DomainChange::Seal,
            vec![shared.id()],
            0x7b,
        );
        let shared_seal = sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .current_control()
            .unwrap();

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
        let (mut server, mut client) = open(&a, &b, &sender, &receiver).await;
        for request in [
            ReplicaDomainSealRequest::Index(first_seal),
            ReplicaDomainSealRequest::Index(shared_seal),
        ] {
            let response;
            (server, client, response) = exchange(&sender, server, client, request).await;
            assert!(matches!(response, ReplicaDomainSealResponse::Index(_)));
        }
        for request in [
            ReplicaDomainSealRequest::Index(mixed),
            ReplicaDomainSealRequest::Fact {
                control: mixed,
                fact: first.id(),
            },
            ReplicaDomainSealRequest::Fact {
                control: mixed,
                fact: second.id(),
            },
            ReplicaDomainSealRequest::Fact {
                control: mixed,
                fact: shared.id(),
            },
        ] {
            let response;
            (server, client, response) = exchange(&sender, server, client, request).await;
            assert_eq!(response, ReplicaDomainSealResponse::Unavailable);
        }
        client.finish().unwrap();
        assert!(server.receive().await.unwrap().is_none());
        drop((a, b));
        wa.await.unwrap();
        wb.await.unwrap();
    })
    .await;
}

struct CountingRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
}

impl Repository for CountingRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

fn retire_management_host(sender: &mut ResourceSession<impl Repository>, host: &Actor) {
    let new_device = DeviceSigningKey::generate(&mut Entropy(0x81)).unwrap();
    let new_manager =
        ManagementSigningKey::generate(ControlScope::User(host.subject.user), &mut Entropy(0x82))
            .unwrap();
    let new_subject = Subject {
        user: host.subject.user,
        device: new_device.device_id(),
    };
    let old = reference(sender.kernel().unwrap(), host);
    let retirement = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(host.subject.user),
                predecessor: old.control,
                term: 0,
                requester: old,
                nonce: IntentNonce::from_bytes([0x83; 32]),
                action: DeviceChanges {
                    enroll: vec![
                        DeviceRegistration::sign(
                            host.subject.user,
                            EndpointId::from_bytes([0x84; 32]),
                            host.receiving.public_key(),
                            &new_device,
                        )
                        .unwrap(),
                    ],
                    retire: CanonicalSet::new(vec![host.subject.device]),
                    next_manager: Some(Appointment::new(1, new_subject, &new_manager).unwrap()),
                },
            },
            &host.device,
        )
        .unwrap(),
        old,
        &host.manager,
    )
    .unwrap();
    sender
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retirement)),
            &mut Entropy(0x85),
        )
        .unwrap();
    assert_eq!(
        sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .qualified_control(),
        Err(RuleError::ManagementHostUnavailable)
    );
}

#[tokio::test]
async fn blocked_seal_replies_wake_without_further_io_on_revocation() {
    deadline(async {
        use iroh::endpoint::{QuicTransportConfig, VarInt};
        for fact_reply in [false, true] {
            for cause in 0..3 {
                let config = QuicTransportConfig::builder()
                    .stream_receive_window(VarInt::from_u32(32))
                    .send_window(64)
                    .build();
                let endpoints = [
                    peer_transport::TransportEndpoint::bind(
                        builder().transport_config(config.clone()),
                    )
                    .await
                    .unwrap(),
                    peer_transport::TransportEndpoint::bind(builder().transport_config(config))
                        .await
                        .unwrap(),
                ];
                let actors = [
                    Actor::new(10, endpoints[0].id()),
                    Actor::new(30, endpoints[1].id()),
                ];
                let host = Actor::new(50, EndpointId::from_bytes([0x50; 32]));
                let reads = Rc::new(Cell::new(0));
                let (mut sender, manager) = setup(
                    CountingRepository {
                        inner: TestRepository::default(),
                        reads: reads.clone(),
                    },
                    &actors,
                    0,
                    true,
                );
                let mut ids: Vec<FactId> = Vec::new();
                for seed in 1..=8 {
                    let fact = file(
                        sender.kernel().unwrap(),
                        &actors[0],
                        ids.last().copied().into_iter().collect(),
                        seed,
                    );
                    sender
                        .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                        .unwrap();
                    ids.push(fact.id());
                }
                change(
                    &mut sender,
                    &actors[0],
                    &manager,
                    DomainChange::Seal,
                    ids.clone(),
                    0x71,
                );
                let control = sender
                    .kernel()
                    .unwrap()
                    .authority(DOMAIN)
                    .unwrap()
                    .current_control()
                    .unwrap();
                if cause == 2 {
                    sender
                        .apply_control(
                            ControlTransition::InitializeUser {
                                genesis: Box::new(host.genesis.clone()),
                                expected_user: host.subject.user,
                                expected_profile: IDENTITY_PROFILE,
                            },
                            &mut Entropy(0x72),
                        )
                        .unwrap();
                    change(
                        &mut sender,
                        &actors[0],
                        &manager,
                        DomainChange::SetMember {
                            user: host.subject.user,
                            role: Some(Role::Manager {
                                editors: true,
                                viewers: true,
                            }),
                        },
                        vec![],
                        0x73,
                    );
                    let next_manager = ManagementSigningKey::generate(
                        ControlScope::Domain(DOMAIN),
                        &mut Entropy(0x74),
                    )
                    .unwrap();
                    let next_host = reference(sender.kernel().unwrap(), &host);
                    change(
                        &mut sender,
                        &actors[0],
                        &manager,
                        DomainChange::Handoff {
                            manager: Appointment::new(1, host.subject, &next_manager).unwrap(),
                            host: next_host,
                        },
                        vec![],
                        0x75,
                    );
                }
                let receiver = session(&actors);
                let (a, b) = tokio::join!(
                    endpoints[0].connect(endpoints[1].addr()),
                    endpoints[1].accept()
                );
                let (a, wa) = a.unwrap();
                let (b, wb) = b.unwrap().unwrap();
                let wa = tokio::spawn(wa);
                let wb = tokio::spawn(wb);
                let [a, b] = authenticate(
                    [a, b],
                    &actors,
                    [sender.kernel().unwrap(), receiver.kernel().unwrap()],
                )
                .await;
                let (server, client) = open(&a, &b, &sender, &receiver).await;
                let command = if fact_reply {
                    ReplicaDomainSealRequest::Fact {
                        control,
                        fact: *ids.last().unwrap(),
                    }
                } else {
                    ReplicaDomainSealRequest::Index(control)
                };
                let mut response = pin!(client.exchange(command));
                let request = tokio::select! {
                    request = server.receive() => request.unwrap().unwrap(),
                    _ = &mut response => panic!("unprepared response"),
                };
                let mut reply = request.prepare_reply(&sender).unwrap();
                let wakes = Arc::<Wakes>::default();
                let waker = Waker::from(wakes.clone());
                let before_reads = reads.get();
                assert!(
                    reply
                        .poll_send(&sender, &mut Context::from_waker(&waker))
                        .is_pending()
                );
                assert_eq!(
                    reads.get(),
                    before_reads,
                    "polling must not read the repository"
                );
                let before_wakes = wakes.count();
                match cause {
                    0 => sender.lock().unwrap(),
                    1 => change(
                        &mut sender,
                        &actors[0],
                        &manager,
                        DomainChange::SetMember {
                            user: actors[1].subject.user,
                            role: None,
                        },
                        vec![],
                        0x76,
                    ),
                    2 => retire_management_host(&mut sender, &host),
                    _ => unreachable!(),
                }
                assert!(
                    wakes.count() > before_wakes,
                    "invalidation must wake blocked output"
                );
                let before_reads = reads.get();
                let result = reply.poll_send(&sender, &mut Context::from_waker(Waker::noop()));
                assert!(
                    matches!(
                        &result,
                        Poll::Ready(Err(TransportError::Rule(
                            RuleError::Locked
                                | RuleError::StaleGeneration
                                | RuleError::ManagementHostUnavailable
                        )))
                    ),
                    "fact={fact_reply}, cause={cause}: {:?}",
                    result.map(|value| value.err())
                );
                assert_eq!(
                    reads.get(),
                    before_reads,
                    "invalidation must not read the repository"
                );
                assert!(matches!(
                    reply.poll_send(&sender, &mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(TransportError::Finished))
                ));
                assert!(response.await.is_err());
                endpoints[0].close().await;
                endpoints[1].close().await;
                wa.await.unwrap();
                wb.await.unwrap();
            }
        }
    })
    .await;
}
