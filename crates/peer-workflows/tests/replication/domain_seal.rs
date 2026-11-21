use peer_workflows::{ReplicaDomainSealRound, ReplicaDomainSealRoundInput, ReplicaDomainSealStep};
use protocol_types::control::ControlScope;
use protocol_types::replication::{ReplicaDomainControlRequest, ReplicaDomainSealRequest};
use protocol_types::seal::HistorySealIndex;
use replica_kernel::files::OpenedResourceFact;
use replica_kernel::identity::DeviceRegistration;
use replica_kernel::replication::ReplicaDomainSealResponse;
use replica_kernel::{ControlRecord, Request, SignedRequest, Subject};

use super::*;

struct ReadFault<R> {
    inner: R,
    fail: Rc<Cell<bool>>,
}

impl<R: Repository> Repository for ReadFault<R> {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        if self.fail.replace(false) {
            return Err(RepositoryError::Unavailable);
        }
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

struct Fixture<R: Repository> {
    sender: Session,
    receiver: ResourceSession<R>,
    control: DomainControlId,
    index: HistorySealIndex,
    parent: FactId,
    child: FactId,
}

fn fixture<R: Repository>(
    alice: &Actor,
    bob: &Actor,
    wrap: impl FnOnce(TestRepository) -> R,
) -> Fixture<R> {
    let (mut sender, manager) = setup_ready(&[alice, bob]);
    set_member_ready(
        &mut sender,
        alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        0x60,
    );
    let (sender, repository) = snapshot(sender);
    let receiver =
        ResourceSession::open(wrap(repository), STORE, store_key(), &mut Entropy(0xf2)).unwrap();
    finish_fixture(sender, receiver, alice, &manager)
}

fn finish_fixture<R: Repository>(
    mut sender: Session,
    mut receiver: ResourceSession<R>,
    alice: &Actor,
    manager: &ManagementSigningKey,
) -> Fixture<R> {
    let parent = file(sender.kernel().unwrap(), alice, vec![], 1);
    let child = (2..=u8::MAX)
        .map(|seed| file(sender.kernel().unwrap(), alice, vec![parent.id()], seed))
        .find(|fact| fact.id() < parent.id())
        .expect("fixture needs a child ordered before its parent");
    let other = (3..=u8::MAX)
        .map(|seed| {
            let mut other_body = file(sender.kernel().unwrap(), alice, vec![], seed)
                .body()
                .clone();
            other_body.resource = ResourceId::from_bytes([0xb1; 32]);
            seal_fact(sender.kernel().unwrap(), alice, other_body)
        })
        .find(|fact| fact.id() > parent.id())
        .expect("fixture needs an unrelated fact ordered after parent");
    let facts: [&OpenedResourceFact; 3] = [&parent, &child, &other];
    for fact in facts {
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
    }
    let ids = facts.iter().map(|fact| fact.id()).collect::<Vec<_>>();
    let index = seal_index(sender.kernel().unwrap(), ids.clone());
    let record = domain_record(
        sender.kernel().unwrap(),
        alice,
        manager,
        DomainChange::Seal,
        ids,
        0x72,
    );
    let control = DomainControlId::from_object_id(record.object_id());
    sender
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record.clone())),
            &mut Entropy(0x74),
        )
        .unwrap();
    receiver
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x74),
        )
        .unwrap();
    sender
        .finish_domain(DOMAIN, control, &index, &mut Entropy(0x73))
        .unwrap();
    Fixture {
        sender,
        receiver,
        control,
        index,
        parent: parent.id(),
        child: child.id(),
    }
}

fn links<R: Repository>(fixture: &Fixture<R>, alice: &Actor, bob: &Actor) -> (Link, Link) {
    connect(
        fixture.sender.kernel().unwrap(),
        alice,
        fixture.receiver.kernel().unwrap(),
        bob,
    )
}

fn supply<R: Repository>(
    fixture: &mut Fixture<R>,
    out: &Link,
    incoming: &Link,
    round: &mut ReplicaDomainSealRound,
    request: ReplicaDomainSealRequest,
) -> ReplicaDomainSealRoundInput {
    let view = fixture
        .sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    let response = fixture
        .sender
        .replica_domain_seal_response(&view, &out.0, request)
        .unwrap();
    fixture
        .receiver
        .supply_replica_domain_seal(round, &incoming.1, &incoming.0, request, response)
        .unwrap()
}

fn step<R: Repository>(
    fixture: &mut Fixture<R>,
    incoming: &Link,
    round: &mut ReplicaDomainSealRound,
) -> ReplicaDomainSealStep {
    fixture
        .receiver
        .advance_replica_domain_seal(round, &incoming.1, &incoming.0, &mut Entropy(0x80))
        .unwrap()
}

fn round<R: Repository>(fixture: &Fixture<R>, incoming: &Link) -> ReplicaDomainSealRound {
    fixture
        .receiver
        .begin_replica_domain_seal_round(&incoming.1, &incoming.0, DOMAIN, fixture.control)
        .unwrap()
}

fn run<R: Repository>(
    fixture: &mut Fixture<R>,
    out: &Link,
    incoming: &Link,
) -> Vec<ReplicaDomainSealStep> {
    let mut round = round(fixture, incoming);
    let mut steps = Vec::new();
    loop {
        let current = step(fixture, incoming, &mut round);
        steps.push(current);
        match current {
            ReplicaDomainSealStep::FetchIndex(id) => {
                assert_eq!(
                    supply(
                        fixture,
                        out,
                        incoming,
                        &mut round,
                        ReplicaDomainSealRequest::Index(id)
                    ),
                    ReplicaDomainSealRoundInput::AcceptedIndex
                );
            }
            ReplicaDomainSealStep::FetchFact { control, fact } => {
                assert_eq!(
                    supply(
                        fixture,
                        out,
                        incoming,
                        &mut round,
                        ReplicaDomainSealRequest::Fact { control, fact }
                    ),
                    ReplicaDomainSealRoundInput::StagedFact
                );
            }
            ReplicaDomainSealStep::Complete => break,
            _ => {}
        }
    }
    steps
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn complete_multi_resource_seal_retains_reverse_sorted_parent_first() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let mut fixture = fixture(&alice, &bob, |repository| repository);
    let (out, incoming) = links(&fixture, &alice, &bob);
    let steps = run(&mut fixture, &out, &incoming);
    let position = |step| steps.iter().position(|value| *value == step).unwrap();
    assert!(
        position(ReplicaDomainSealStep::FetchFact {
            control: fixture.control,
            fact: fixture.child
        }) < position(ReplicaDomainSealStep::FetchFact {
            control: fixture.control,
            fact: fixture.parent
        })
    );
    assert!(
        position(ReplicaDomainSealStep::RetainedFact(fixture.parent))
            < position(ReplicaDomainSealStep::RetainedFact(fixture.child))
    );
    assert!(steps.contains(&ReplicaDomainSealStep::Settled(fixture.control)));
    assert_eq!(
        fixture
            .receiver
            .local_history_seal_index(DOMAIN, fixture.control)
            .unwrap(),
        Some(fixture.index)
    );
    let authority = fixture
        .receiver
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap();
    assert!(authority.is_control_ready(fixture.control).unwrap());
    assert!(authority.is_confirmed(fixture.parent));
    assert!(authority.is_confirmed(fixture.child));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bad_commitment_and_substituted_fact_are_rejected_before_writes() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let mut fixture = fixture(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let (out, incoming) = links(&fixture, &alice, &bob);
    let mut round = round(&fixture, &incoming);
    assert_eq!(
        step(&mut fixture, &incoming, &mut round),
        ReplicaDomainSealStep::FetchIndex(fixture.control)
    );
    let request = ReplicaDomainSealRequest::Index(fixture.control);
    let commits = audit.commits.get();
    assert_eq!(
        fixture.receiver.supply_replica_domain_seal(
            &mut round,
            &incoming.1,
            &incoming.0,
            request,
            ReplicaDomainSealResponse::Index(Box::new(HistorySealIndex::empty(DOMAIN))),
        ),
        Err(IntentError::Rule(RuleError::NonClosedSeal))
    );
    assert_eq!(
        supply(&mut fixture, &out, &incoming, &mut round, request),
        ReplicaDomainSealRoundInput::AcceptedIndex
    );
    let ReplicaDomainSealStep::FetchFact { control, fact } =
        step(&mut fixture, &incoming, &mut round)
    else {
        panic!("expected a fact")
    };
    let wrong_id = if fact == fixture.child {
        fixture.parent
    } else {
        fixture.child
    };
    let view = fixture
        .sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    let ReplicaDomainSealResponse::Fact(wrong) = fixture
        .sender
        .replica_domain_seal_response(
            &view,
            &out.0,
            ReplicaDomainSealRequest::Fact {
                control,
                fact: wrong_id,
            },
        )
        .unwrap()
    else {
        panic!("expected the other original")
    };
    assert_eq!(
        fixture.receiver.supply_replica_domain_seal(
            &mut round,
            &incoming.1,
            &incoming.0,
            ReplicaDomainSealRequest::Fact { control, fact },
            ReplicaDomainSealResponse::Fact(wrong),
        ),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    assert_eq!(audit.commits.get(), commits);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn mixed_phase_index_and_even_its_readable_fact_are_hidden_until_the_whole_seal_is_disclosable() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, manager) = setup_ready(&[&alice, &bob]);
    let old_policy = sender
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let old = file(sender.kernel().unwrap(), &alice, vec![], 1);
    sender
        .retain_history_candidate(old.original(), &mut Entropy(0x70))
        .unwrap();
    set_member_ready(
        &mut sender,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![old.id()],
        0x60,
    );
    let shared = file(sender.kernel().unwrap(), &alice, vec![old.id()], 2);
    sender
        .retain_history_candidate(shared.original(), &mut Entropy(0x71))
        .unwrap();
    let ids = vec![old.id(), shared.id()];
    let index = seal_index(sender.kernel().unwrap(), ids.clone());
    let record = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Seal,
        ids,
        0x72,
    );
    let control = DomainControlId::from_object_id(record.object_id());
    sender
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x73),
        )
        .unwrap();
    sender
        .finish_domain(DOMAIN, control, &index, &mut Entropy(0x74))
        .unwrap();
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        sender.kernel().unwrap(),
        &bob,
    );
    let view = sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    let commands = [
        ReplicaDomainSealRequest::Index(control),
        ReplicaDomainSealRequest::Fact {
            control,
            fact: old.id(),
        },
        ReplicaDomainSealRequest::Fact {
            control,
            fact: shared.id(),
        },
    ];
    for request in commands {
        assert_eq!(
            sender.replica_domain_seal_response(&view, &out.0, request),
            Ok(ReplicaDomainSealResponse::Unavailable)
        );
    }

    let caller = alice.caller(sender.kernel().unwrap());
    let plan = sender
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            old_policy,
            &CanonicalSet::new(vec![bob.subject.user]),
            IntentNonce::from_bytes([0x75; 32]),
        )
        .unwrap();
    let grant = sender
        .prepare_history_key_grant_with_stored_secret(&caller, &plan, &mut Entropy(0x76))
        .unwrap();
    let record = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::GrantHistory {
            grant: Box::new(grant),
        },
        vec![],
        0x75,
    );
    let grant_id = DomainControlId::from_object_id(record.object_id());
    sender
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x77),
        )
        .unwrap();
    sender
        .finish_domain(
            DOMAIN,
            grant_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x78),
        )
        .unwrap();
    let view = sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    assert_eq!(
        sender.replica_domain_seal_response(&view, &out.0, commands[0]),
        Ok(ReplicaDomainSealResponse::Index(Box::new(index)))
    );
    for (request, original) in [
        (commands[1], old.original()),
        (commands[2], shared.original()),
    ] {
        assert_eq!(
            sender.replica_domain_seal_response(&view, &out.0, request),
            Ok(ReplicaDomainSealResponse::Fact(Box::new(original.clone())))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn seal_round_recovers_uncertain_candidate_and_completion_commits() {
    for (completion, committed) in [(false, false), (false, true), (true, false), (true, true)] {
        let alice = Actor::new(10);
        let bob = Actor::new(30);
        let fault = Rc::new(Cell::new(None));
        let mut fixture = fixture(&alice, &bob, |inner| FaultRepository {
            inner,
            fault: fault.clone(),
        });
        let (out, incoming) = links(&fixture, &alice, &bob);
        let mut work = round(&fixture, &incoming);
        assert_eq!(
            step(&mut fixture, &incoming, &mut work),
            ReplicaDomainSealStep::FetchIndex(fixture.control)
        );
        let request = ReplicaDomainSealRequest::Index(fixture.control);
        assert_eq!(
            supply(&mut fixture, &out, &incoming, &mut work, request),
            ReplicaDomainSealRoundInput::AcceptedIndex
        );
        for _ in 0..fixture.index.facts().count() {
            let ReplicaDomainSealStep::FetchFact { control, fact } =
                step(&mut fixture, &incoming, &mut work)
            else {
                panic!("expected a missing original")
            };
            assert_eq!(
                supply(
                    &mut fixture,
                    &out,
                    &incoming,
                    &mut work,
                    ReplicaDomainSealRequest::Fact { control, fact },
                ),
                ReplicaDomainSealRoundInput::StagedFact
            );
        }
        if completion {
            for _ in 0..fixture.index.facts().count() {
                assert!(matches!(
                    step(&mut fixture, &incoming, &mut work),
                    ReplicaDomainSealStep::RetainedFact(_)
                ));
            }
        }
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert_eq!(
            fixture.receiver.advance_replica_domain_seal(
                &mut work,
                &incoming.1,
                &incoming.0,
                &mut Entropy(0x81),
            ),
            Err(IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            }))
        );
        assert!(matches!(
            fixture.receiver.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        fixture.receiver.recover(&mut Entropy(0x82)).unwrap();
        assert!(
            fixture
                .receiver
                .kernel()
                .unwrap()
                .has_resource_fact(DOMAIN, RESOURCE, fixture.parent)
                .unwrap()
        );
        assert_eq!(
            fixture
                .receiver
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .is_control_ready(fixture.control),
            Ok(completion)
        );
        let (out, incoming) = links(&fixture, &alice, &bob);
        run(&mut fixture, &out, &incoming);
        let receiver = ResourceSession::open(
            fixture.receiver.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x83),
        )
        .unwrap();
        assert_eq!(
            receiver
                .local_history_seal_index(DOMAIN, fixture.control)
                .unwrap(),
            Some(fixture.index)
        );
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 3);
    }
}

#[cfg(target_os = "linux")]
struct SqliteFault {
    inner: local_repository::SqliteRepository,
    fault: Rc<Cell<Option<Fault>>>,
}

#[cfg(target_os = "linux")]
impl Repository for SqliteFault {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        match self.fault.take() {
            Some(Fault::BeforeCommit) => Err(RepositoryError::Unavailable),
            Some(Fault::AfterCommit) => {
                self.inner.commit(transaction)?;
                Err(RepositoryError::OutcomeUnknown)
            }
            Some(Fault::RecoveryBarrier) => panic!("unexpected recovery fault"),
            None => self.inner.commit(transaction),
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sqlite_cold_reopen_preserves_only_durable_seal_progress() {
    use local_repository::SqliteRepository;

    for completion in [false, true] {
        for committed in [false, true] {
            for recover in [false, true] {
                let scratch = support::durable::Scratch::new("domain-seal");
                let path = scratch.0.join("receiver.sqlite");
                let alice = Actor::new(10);
                let bob = Actor::new(30);
                let fault = Rc::new(Cell::new(None));
                let (mut sender, manager) = setup_ready(&[&alice, &bob]);
                let (mut receiver, receiver_manager) = setup_repository_ready(
                    SqliteFault {
                        inner: SqliteRepository::create(&path).unwrap(),
                        fault: fault.clone(),
                    },
                    &[&alice, &bob],
                    0xf0,
                );
                set_member_ready(
                    &mut sender,
                    &alice,
                    &manager,
                    bob.subject.user,
                    Some(Role::Viewer),
                    vec![],
                    0x60,
                );
                set_member_ready(
                    &mut receiver,
                    &alice,
                    &receiver_manager,
                    bob.subject.user,
                    Some(Role::Viewer),
                    vec![],
                    0x60,
                );
                let mut fixture = finish_fixture(sender, receiver, &alice, &manager);
                let (out, incoming) = links(&fixture, &alice, &bob);
                let mut work = round(&fixture, &incoming);
                assert_eq!(
                    step(&mut fixture, &incoming, &mut work),
                    ReplicaDomainSealStep::FetchIndex(fixture.control)
                );
                let request = ReplicaDomainSealRequest::Index(fixture.control);
                assert_eq!(
                    supply(&mut fixture, &out, &incoming, &mut work, request),
                    ReplicaDomainSealRoundInput::AcceptedIndex
                );
                for _ in 0..fixture.index.facts().count() {
                    let ReplicaDomainSealStep::FetchFact { control, fact } =
                        step(&mut fixture, &incoming, &mut work)
                    else {
                        panic!("expected a missing original")
                    };
                    assert_eq!(
                        supply(
                            &mut fixture,
                            &out,
                            &incoming,
                            &mut work,
                            ReplicaDomainSealRequest::Fact { control, fact },
                        ),
                        ReplicaDomainSealRoundInput::StagedFact
                    );
                }
                if completion {
                    for _ in 0..fixture.index.facts().count() {
                        assert!(matches!(
                            step(&mut fixture, &incoming, &mut work),
                            ReplicaDomainSealStep::RetainedFact(_)
                        ));
                    }
                }
                fault.set(Some(if committed {
                    Fault::AfterCommit
                } else {
                    Fault::BeforeCommit
                }));
                assert_eq!(
                    fixture.receiver.advance_replica_domain_seal(
                        &mut work,
                        &incoming.1,
                        &incoming.0,
                        &mut Entropy(0x81),
                    ),
                    Err(IntentError::Repository(if committed {
                        RepositoryError::OutcomeUnknown
                    } else {
                        RepositoryError::Unavailable
                    }))
                );
                assert!(matches!(
                    fixture.receiver.kernel(),
                    Err(IntentError::RecoveryRequired)
                ));
                if recover {
                    fixture.receiver.recover(&mut Entropy(0x82)).unwrap();
                }
                let Fixture {
                    sender,
                    receiver,
                    control,
                    index,
                    parent,
                    child,
                } = fixture;
                drop(receiver.into_repository());
                let receiver = ResourceSession::open(
                    SqliteFault {
                        inner: SqliteRepository::open(&path).unwrap(),
                        fault,
                    },
                    STORE,
                    store_key(),
                    &mut Entropy(0x83),
                )
                .unwrap();
                let kernel = receiver.kernel().unwrap();
                let durable = committed || recover;
                assert_eq!(
                    kernel.retained_fact_count(),
                    if completion { 3 } else { u64::from(durable) }
                );
                assert_eq!(
                    kernel.authority(DOMAIN).unwrap().is_control_ready(control),
                    Ok(completion && durable)
                );
                assert_eq!(
                    receiver.local_history_seal_index(DOMAIN, control).unwrap(),
                    (completion && durable).then_some(index.clone())
                );
                let mut fixture = Fixture {
                    sender,
                    receiver,
                    control,
                    index,
                    parent,
                    child,
                };
                let (out, incoming) = links(&fixture, &alice, &bob);
                run(&mut fixture, &out, &incoming);
                assert_eq!(fixture.receiver.kernel().unwrap().retained_fact_count(), 3);
                assert_eq!(
                    fixture
                        .receiver
                        .local_history_seal_index(DOMAIN, control)
                        .unwrap(),
                    Some(fixture.index)
                );
            }
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn output_and_intake_are_invalidated_by_session_close_and_lock() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let mut fixture = fixture(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let (out, incoming) = links(&fixture, &alice, &bob);
    let intake = fixture
        .receiver
        .kernel()
        .unwrap()
        .open_replica_domain_seal_intake(&incoming.1, &incoming.0, DOMAIN, fixture.control)
        .unwrap();
    let mut invalidated = intake.invalidated();
    assert!(!source::invalidated(&mut invalidated));
    let mut round = round(&fixture, &incoming);
    let view = fixture
        .sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    fixture.sender.lock().unwrap();
    assert_eq!(
        fixture.sender.replica_domain_seal_response(
            &view,
            &out.0,
            ReplicaDomainSealRequest::Index(fixture.control),
        ),
        Err(IntentError::Rule(RuleError::Locked))
    );
    fixture.receiver.lock().unwrap();
    assert!(source::invalidated(&mut invalidated));
    assert!(
        fixture
            .receiver
            .advance_replica_domain_seal(&mut round, &incoming.1, &incoming.0, &mut NoEntropy)
            .is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn seal_inspection_checks_scope_membership_and_pending_boundaries() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob, |repository| repository);
    let (out, incoming) = links(&fixture, &alice, &bob);
    let sender = fixture.sender.kernel().unwrap();
    let receiver = fixture.receiver.kernel().unwrap();
    let view = fixture
        .sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    let unknown = DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    let absent = FactId::from_object_id(ObjectId::from_bytes([0xfe; 32]));

    assert_eq!(
        receiver.check_domain_seal_pending(DOMAIN, fixture.control),
        Ok(fixture.index.commitment())
    );
    assert_eq!(
        receiver
            .authority(DOMAIN)
            .unwrap()
            .is_seal_empty(fixture.control),
        Ok(false)
    );
    assert_eq!(
        sender
            .authority(DOMAIN)
            .unwrap()
            .is_seal_empty(fixture.control),
        Ok(true)
    );
    assert_eq!(
        sender.check_domain_seal_pending(DOMAIN, fixture.control),
        Err(RuleError::ClosedPhase)
    );
    assert_eq!(
        receiver.authority(DOMAIN).unwrap().is_seal_empty(unknown),
        Err(RuleError::ClosedPhase)
    );
    assert_eq!(
        receiver.missing_domain_seal_facts(DOMAIN, &fixture.index),
        Ok(fixture.index.facts().collect())
    );
    let foreign = AccessDomainId::from_bytes([0xee; 32]);
    assert_eq!(
        receiver.missing_domain_seal_facts(DOMAIN, &HistorySealIndex::empty(foreign)),
        Err(RuleError::WrongScope)
    );
    let misplaced = HistorySealIndex::new(
        DOMAIN,
        [(
            ResourceId::from_bytes([0xef; 32]),
            CanonicalSet::new(vec![fixture.parent]),
        )]
        .into_iter()
        .collect(),
    )
    .unwrap();
    assert_eq!(
        sender.missing_domain_seal_facts(DOMAIN, &misplaced),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        sender.check_replica_domain_seal_index(&view, &out.0, fixture.control, &misplaced),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        sender.check_replica_domain_seal_index(
            &view,
            &out.0,
            fixture.control,
            &HistorySealIndex::empty(foreign),
        ),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        sender.check_replica_domain_seal_index(&view, &out.0, fixture.control, &fixture.index),
        Ok(())
    );
    assert_eq!(
        sender.replica_domain_seal_fact(&view, &out.0, fixture.control, &fixture.index, absent),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        sender.check_replica_domain_seal_control(&view, &out.0, unknown),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        fixture.sender.replica_domain_seal_response(
            &view,
            &out.0,
            ReplicaDomainSealRequest::Index(unknown),
        ),
        Ok(ReplicaDomainSealResponse::Unavailable)
    );
    let intake = receiver
        .open_replica_domain_seal_intake(&incoming.1, &incoming.0, DOMAIN, fixture.control)
        .unwrap();
    assert_eq!(intake.expected_seal(), Some(fixture.index.commitment()));
    assert_eq!(
        receiver.check_replica_domain_seal_intake(&intake, &incoming.1, &incoming.0),
        Ok(())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn seal_responses_never_mask_storage_recovery_or_stale_views() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob, |repository| repository);
    let fail = Rc::new(Cell::new(false));
    let mut sender = ResourceSession::open(
        ReadFault {
            inner: fixture.sender.into_repository(),
            fail: fail.clone(),
        },
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        fixture.receiver.kernel().unwrap(),
        &bob,
    );
    let view = sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    let requests = [
        ReplicaDomainSealRequest::Index(fixture.control),
        ReplicaDomainSealRequest::Fact {
            control: fixture.control,
            fact: fixture.parent,
        },
    ];
    fail.set(true);
    assert_eq!(
        sender.replica_domain_seal_response(&view, &out.0, requests[0]),
        Err(IntentError::Repository(RepositoryError::Unavailable))
    );
    for request in requests {
        assert_eq!(
            sender.replica_domain_seal_response(&view, &out.0, request),
            Err(IntentError::RecoveryRequired)
        );
    }
    sender.recover(&mut Entropy(0x91)).unwrap();
    for request in requests {
        assert_eq!(
            sender.replica_domain_seal_response(&view, &out.0, request),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn forked_and_suspended_authorities_fail_closed_before_seal_disclosure() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut sender, manager) = setup_ready(&[&alice, &bob, &carol]);
    set_member_ready(
        &mut sender,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        0x60,
    );
    let (mut sender, repository) = snapshot(sender);
    let receiver =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xf2)).unwrap();
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let view = sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    let first = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Editor),
        },
        vec![],
        0x61,
    );
    let second = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![],
        0x62,
    );
    let control = DomainControlId::from_object_id(first.object_id());
    for (branch, record) in [first, second].into_iter().enumerate() {
        sender
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record)),
                &mut Entropy(0x63),
            )
            .unwrap_or_else(|error| panic!("branch {branch}: {error:?}"));
    }
    let request = ReplicaDomainSealRequest::Index(control);
    assert_eq!(
        sender.replica_domain_seal_response(&view, &out.0, request),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(
        sender
            .open_replica_domain_control(&out.1, &out.0, DOMAIN)
            .err(),
        Some(IntentError::Rule(RuleError::ControlFork))
    );
    let authority = sender.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(
        authority.selected_phase_key_policies(),
        Err(RuleError::ControlFork)
    );
    assert_eq!(
        authority.selected_history_grants(),
        Err(RuleError::ControlFork)
    );

    let (mut sender, manager) = setup_ready(&[&alice, &bob, &carol]);
    set_member_ready(
        &mut sender,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        0x70,
    );
    set_member_ready(
        &mut sender,
        &alice,
        &manager,
        carol.subject.user,
        Some(Role::Manager {
            editors: true,
            viewers: true,
        }),
        vec![],
        0x71,
    );
    let next_manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x72)).unwrap();
    let handoff = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Handoff {
            manager: Appointment::new(1, carol.subject, &next_manager).unwrap(),
            host: carol.reference(sender.kernel().unwrap()),
        },
        vec![],
        0x73,
    );
    let handoff_id = DomainControlId::from_object_id(handoff.object_id());
    sender
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(handoff)),
            &mut Entropy(0x74),
        )
        .unwrap();
    sender
        .finish_domain(
            DOMAIN,
            handoff_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x75),
        )
        .unwrap();
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let view = sender
        .open_replica_domain_control(&out.1, &out.0, DOMAIN)
        .unwrap();
    let new_device = DeviceSigningKey::generate(&mut Entropy(0x76)).unwrap();
    let new_manager =
        ManagementSigningKey::generate(ControlScope::User(carol.subject.user), &mut Entropy(0x77))
            .unwrap();
    let next_subject = Subject {
        user: carol.subject.user,
        device: new_device.device_id(),
    };
    let old = carol.reference(sender.kernel().unwrap());
    let retirement = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(carol.subject.user),
                predecessor: old.control,
                term: 0,
                requester: old,
                nonce: IntentNonce::from_bytes([0x78; 32]),
                action: DeviceChanges {
                    enroll: vec![
                        DeviceRegistration::sign(
                            carol.subject.user,
                            EndpointId::from_bytes([0x79; 32]),
                            carol.receiving.public_key(),
                            &new_device,
                        )
                        .unwrap(),
                    ],
                    retire: CanonicalSet::new(vec![carol.subject.device]),
                    next_manager: Some(Appointment::new(1, next_subject, &new_manager).unwrap()),
                },
            },
            &carol.device,
        )
        .unwrap(),
        old,
        &carol.manager,
    )
    .unwrap();
    sender
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retirement)),
            &mut Entropy(0x7a),
        )
        .unwrap();
    assert_eq!(
        sender.replica_domain_seal_response(
            &view,
            &out.0,
            ReplicaDomainSealRequest::Index(handoff_id)
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(
        sender
            .open_replica_domain_control(&out.1, &out.0, DOMAIN)
            .err(),
        Some(IntentError::Rule(RuleError::ManagementHostUnavailable))
    );
    let authority = sender.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(
        authority.selected_phase_key_policies(),
        Err(RuleError::ManagementHostUnavailable)
    );
    assert_eq!(
        authority.selected_history_grants(),
        Err(RuleError::ManagementHostUnavailable)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn evidence_reads_recheck_connection_even_when_the_read_fails() {
    for (seal, failing_read) in [(false, false), (false, true), (true, false), (true, true)] {
        let alice = Actor::new(10);
        let bob = Actor::new(30);
        let fixture = fixture(&alice, &bob, |repository| repository);
        let audit = Audit::default();
        let fail = Rc::new(Cell::new(false));
        let sender = ResourceSession::open(
            AuditedRepository {
                inner: ReadFault {
                    inner: fixture.sender.into_repository(),
                    fail: fail.clone(),
                },
                audit: audit.clone(),
            },
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let (out, _) = connect(
            sender.kernel().unwrap(),
            &alice,
            fixture.receiver.kernel().unwrap(),
            &bob,
        );
        let view = sender
            .open_replica_domain_control(&out.1, &out.0, DOMAIN)
            .unwrap();
        let reads = audit.reads.get();
        let commits = audit.commits.get();
        fail.set(failing_read);
        let guard = out.0.close_on_drop();
        *audit.on_read.borrow_mut() = Some(Box::new(move || drop(guard)));
        let result = if seal {
            sender
                .replica_domain_seal_response(
                    &view,
                    &out.0,
                    ReplicaDomainSealRequest::Index(fixture.control),
                )
                .map(|_| ())
        } else {
            sender
                .replica_domain_control_response(
                    &view,
                    &out.0,
                    ReplicaDomainControlRequest::Original(fixture.control),
                )
                .map(|_| ())
        };
        assert_eq!(result, Err(IntentError::Rule(RuleError::StaleGeneration)));
        assert_eq!(audit.reads.get(), reads + 1);
        assert_eq!(audit.commits.get(), commits);
        assert_eq!(
            sender.kernel().err(),
            failing_read.then_some(IntentError::RecoveryRequired)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn opening_a_seal_original_rechecks_connection_after_material_io() {
    for failing_read in [false, true] {
        let alice = Actor::new(10);
        let bob = Actor::new(30);
        let audit = Audit::default();
        let fail = Rc::new(Cell::new(false));
        let mut fixture = fixture(&alice, &bob, |inner| AuditedRepository {
            inner: ReadFault {
                inner,
                fail: fail.clone(),
            },
            audit: audit.clone(),
        });
        let (out, incoming) = links(&fixture, &alice, &bob);
        let mut round = round(&fixture, &incoming);
        assert_eq!(
            step(&mut fixture, &incoming, &mut round),
            ReplicaDomainSealStep::FetchIndex(fixture.control)
        );
        let index_request = ReplicaDomainSealRequest::Index(fixture.control);
        assert_eq!(
            supply(&mut fixture, &out, &incoming, &mut round, index_request),
            ReplicaDomainSealRoundInput::AcceptedIndex
        );
        let ReplicaDomainSealStep::FetchFact { control, fact } =
            step(&mut fixture, &incoming, &mut round)
        else {
            panic!("expected a missing original")
        };
        let request = ReplicaDomainSealRequest::Fact { control, fact };
        let view = fixture
            .sender
            .open_replica_domain_control(&out.1, &out.0, DOMAIN)
            .unwrap();
        let response = fixture
            .sender
            .replica_domain_seal_response(&view, &out.0, request)
            .unwrap();
        let reads = audit.reads.get();
        let commits = audit.commits.get();
        fail.set(failing_read);
        let guard = incoming.0.close_on_drop();
        *audit.on_read.borrow_mut() = Some(Box::new(move || drop(guard)));
        assert_eq!(
            fixture.receiver.supply_replica_domain_seal(
                &mut round,
                &incoming.1,
                &incoming.0,
                request,
                response,
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(audit.reads.get(), reads + 1);
        assert_eq!(audit.commits.get(), commits);
        assert_eq!(
            fixture.receiver.kernel().err(),
            failing_read.then_some(IntentError::RecoveryRequired)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalidation_during_a_commit_recovers_only_the_durable_seal_progress() {
    for completion in [false, true] {
        for fault in [None, Some(Fault::BeforeCommit), Some(Fault::AfterCommit)] {
            let alice = Actor::new(10);
            let bob = Actor::new(30);
            let audit = Audit::default();
            let injected = Rc::new(Cell::new(None));
            let mut fixture = fixture(&alice, &bob, |inner| AuditedRepository {
                inner: FaultRepository {
                    inner,
                    fault: injected.clone(),
                },
                audit: audit.clone(),
            });
            let (out, incoming) = links(&fixture, &alice, &bob);
            let mut work = round(&fixture, &incoming);
            let index = step(&mut fixture, &incoming, &mut work);
            assert_eq!(index, ReplicaDomainSealStep::FetchIndex(fixture.control));
            let request = ReplicaDomainSealRequest::Index(fixture.control);
            assert_eq!(
                supply(&mut fixture, &out, &incoming, &mut work, request),
                ReplicaDomainSealRoundInput::AcceptedIndex
            );
            for _ in 0..fixture.index.facts().count() {
                let ReplicaDomainSealStep::FetchFact { control, fact } =
                    step(&mut fixture, &incoming, &mut work)
                else {
                    panic!("expected a missing original")
                };
                assert_eq!(
                    supply(
                        &mut fixture,
                        &out,
                        &incoming,
                        &mut work,
                        ReplicaDomainSealRequest::Fact { control, fact },
                    ),
                    ReplicaDomainSealRoundInput::StagedFact
                );
            }
            if completion {
                for _ in 0..fixture.index.facts().count() {
                    assert!(matches!(
                        step(&mut fixture, &incoming, &mut work),
                        ReplicaDomainSealStep::RetainedFact(_)
                    ));
                }
            }
            let committed = !matches!(fault, Some(Fault::BeforeCommit));
            injected.set(fault);
            let guard = incoming.0.close_on_drop();
            *audit.on_commit.borrow_mut() = Some(Box::new(move || drop(guard)));
            assert_eq!(
                fixture.receiver.advance_replica_domain_seal(
                    &mut work,
                    &incoming.1,
                    &incoming.0,
                    &mut Entropy(0x91),
                ),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert!(matches!(
                fixture.receiver.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            fixture.receiver.recover(&mut Entropy(0x92)).unwrap();
            let kernel = fixture.receiver.kernel().unwrap();
            assert_eq!(
                kernel.retained_fact_count(),
                if completion { 3 } else { u64::from(committed) }
            );
            assert_eq!(
                kernel
                    .authority(DOMAIN)
                    .unwrap()
                    .is_control_ready(fixture.control),
                Ok(completion && committed)
            );
            let (out, incoming) = links(&fixture, &alice, &bob);
            run(&mut fixture, &out, &incoming);
            assert_eq!(
                fixture
                    .receiver
                    .local_history_seal_index(DOMAIN, fixture.control)
                    .unwrap(),
                Some(fixture.index)
            );
        }
    }
}
