use std::collections::BTreeMap;

use resource_service::{ReplicaMetadataInput, ReplicaMetadataStep};

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn material_policy_hints_require_the_exact_live_request_without_material_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (sender, mut receiver, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let fact = file(sender.kernel().unwrap(), &alice, vec![], 1);
    let other = file(sender.kernel().unwrap(), &alice, vec![], 2);
    let (_, link) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&link.1, &link.0, target())
        .unwrap();
    let concurrent = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&link.1, &link.0, target())
        .unwrap();
    let mut round = receiver
        .begin_replica_metadata(intake, &link.0, &CanonicalSet::new(vec![fact.id()]))
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    assert_eq!(
        receiver.replica_metadata_candidate_policy(&round, &link.0, fact.id(), fact.original()),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    assert_eq!(
        receiver.advance_replica_metadata(&mut round, &link.0, &mut NoEntropy),
        Ok(ReplicaMetadataStep::Fetch(fact.id()))
    );
    for (id, original) in [
        (other.id(), other.original()),
        (fact.id(), other.original()),
    ] {
        assert_eq!(
            receiver.replica_metadata_candidate_policy(&round, &link.0, id, original),
            Err(IntentError::Rule(RuleError::WrongScope))
        );
    }
    for _ in 0..2 {
        assert_eq!(
            receiver.replica_metadata_candidate_policy(&round, &link.0, fact.id(), fact.original()),
            Ok(Some(fact.body().policy))
        );
    }
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
    assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
    receive(&mut receiver, &concurrent, &link, fact.original()).unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    assert_eq!(
        receiver.replica_metadata_candidate_policy(&round, &link.0, fact.id(), fact.original()),
        Ok(None)
    );
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
    receiver.lock().unwrap();
    assert_eq!(
        receiver.replica_metadata_candidate_policy(&round, &link.0, fact.id(), fact.original()),
        Err(IntentError::Rule(RuleError::Locked))
    );
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn an_in_flight_request_can_finish_from_another_intakes_durable_original() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for ancestor_requested in [false, true] {
        let audit = Audit::default();
        let (sender, mut receiver, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
            inner,
            audit: audit.clone(),
        });
        let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
        let head = file(sender.kernel().unwrap(), &alice, vec![root.id()], 2);
        let (_, link) = connect(
            sender.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let intake = || {
            receiver
                .kernel()
                .unwrap()
                .open_replica_intake(&link.1, &link.0, target())
                .unwrap()
        };
        let concurrent = intake();
        let before = (audit.reads.get(), audit.commits.get());
        let mut empty = receiver
            .begin_replica_metadata(intake(), &link.0, &CanonicalSet::new(vec![]))
            .unwrap();
        let mut round = receiver
            .begin_replica_metadata(intake(), &link.0, &CanonicalSet::new(vec![head.id()]))
            .unwrap();
        assert_eq!(
            receiver.advance_replica_metadata(&mut empty, &link.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Complete)
        );
        assert_eq!((audit.reads.get(), audit.commits.get()), before);
        assert_eq!(
            receiver.advance_replica_metadata(&mut round, &link.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Fetch(head.id()))
        );
        if ancestor_requested {
            assert_eq!(
                receiver.supply_replica_metadata(
                    &mut round,
                    &link.0,
                    head.id(),
                    head.original(),
                    &mut NoEntropy
                ),
                Ok(ReplicaMetadataInput::WaitingDependencies)
            );
            assert_eq!(
                receiver.advance_replica_metadata(&mut round, &link.0, &mut NoEntropy),
                Ok(ReplicaMetadataStep::Fetch(root.id()))
            );
        }
        for fact in [&root, &head] {
            receive(&mut receiver, &concurrent, &link, fact.original()).unwrap();
        }
        let before = (audit.reads.get(), audit.commits.get());
        assert_eq!(
            receiver.advance_replica_metadata(&mut round, &link.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Retained(if ancestor_requested {
                root.id()
            } else {
                head.id()
            }))
        );
        if ancestor_requested {
            assert_eq!(
                receiver.advance_replica_metadata(&mut round, &link.0, &mut NoEntropy),
                Ok(ReplicaMetadataStep::Retained(head.id()))
            );
        }
        assert_eq!(
            receiver.advance_replica_metadata(&mut round, &link.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Complete)
        );
        assert_eq!((audit.reads.get(), audit.commits.get()), before);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_head_only_round_fetches_shared_ancestry_once_and_duplicates_do_no_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut sender, mut receiver, repository, _) =
        sessions(&alice, &bob, |inner| AuditedRepository {
            inner,
            audit: audit.clone(),
        });
    let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
    let mut facts = vec![root];
    for ordinal in 2..=65 {
        facts.push(file(
            sender.kernel().unwrap(),
            &alice,
            vec![facts[0].id()],
            ordinal,
        ));
    }
    let head = file(
        sender.kernel().unwrap(),
        &alice,
        facts[1..].iter().map(|fact| fact.id()).collect(),
        66,
    );
    let head_id = head.id();
    facts.push(head);
    for fact in &facts {
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
    }
    let (out, mut incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let view = sender
        .kernel()
        .unwrap()
        .open_replica_view(&out.1, &out.0, target(), &[])
        .unwrap();
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    let mut round = receiver
        .begin_replica_metadata(intake, &incoming.0, &CanonicalSet::new(vec![head_id]))
        .unwrap();
    assert_eq!(round.target(), target());
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
    // Reuse the same wide DAG to exercise arrivals after planning, both for
    // untouched seeds and for a buffered original's queued dependencies.
    let mut queued = Vec::new();
    for dependencies in [false, true] {
        let intake = receiver
            .kernel()
            .unwrap()
            .open_replica_intake(&incoming.1, &incoming.0, target())
            .unwrap();
        let seeds = CanonicalSet::new(if dependencies {
            vec![head_id]
        } else {
            facts.iter().map(|fact| fact.id()).collect()
        });
        let planned = (audit.reads.get(), audit.commits.get());
        let mut observer = receiver
            .begin_replica_metadata(intake, &incoming.0, &seeds)
            .unwrap();
        assert_eq!((audit.reads.get(), audit.commits.get()), planned);
        let mut expected = seeds.as_slice().to_vec();
        if dependencies {
            assert_eq!(
                receiver.advance_replica_metadata(&mut observer, &incoming.0, &mut NoEntropy),
                Ok(ReplicaMetadataStep::Fetch(head_id))
            );
            assert_eq!(
                receiver.supply_replica_metadata(
                    &mut observer,
                    &incoming.0,
                    head_id,
                    facts.last().unwrap().original(),
                    &mut NoEntropy,
                ),
                Ok(ReplicaMetadataInput::WaitingDependencies)
            );
            expected = facts
                .last()
                .unwrap()
                .original()
                .encrypted
                .header
                .context
                .parents
                .as_slice()
                .to_vec();
            expected.push(head_id);
        }
        queued.push((observer, expected));
    }
    assert_eq!(audit.commits.get(), before.1);
    let mut fetched = BTreeMap::new();
    loop {
        match receiver
            .advance_replica_metadata(&mut round, &incoming.0, &mut Entropy(0xa0))
            .unwrap()
        {
            ReplicaMetadataStep::Fetch(id) => {
                let before = (audit.reads.get(), audit.commits.get());
                assert_eq!(
                    receiver.advance_replica_metadata(&mut round, &incoming.0, &mut NoEntropy),
                    Ok(ReplicaMetadataStep::Fetch(id))
                );
                let original = sender
                    .kernel()
                    .unwrap()
                    .replica_fact(&view, &out.0, id)
                    .unwrap();
                let unknown = FactId::from_object_id(ObjectId::from_bytes([0xff; 32]));
                assert_eq!(
                    receiver.supply_replica_metadata(
                        &mut round,
                        &incoming.0,
                        unknown,
                        original,
                        &mut NoEntropy
                    ),
                    Err(IntentError::Rule(RuleError::WrongScope))
                );
                assert_eq!((audit.reads.get(), audit.commits.get()), before);
                *fetched.entry(id).or_insert(0) += 1;
                let result = receiver
                    .supply_replica_metadata(
                        &mut round,
                        &incoming.0,
                        id,
                        original,
                        &mut Entropy(0xa1),
                    )
                    .unwrap();
                let before = (audit.reads.get(), audit.commits.get());
                assert_eq!(
                    receiver.supply_replica_metadata(
                        &mut round,
                        &incoming.0,
                        id,
                        original,
                        &mut NoEntropy
                    ),
                    Ok(result)
                );
                assert_eq!((audit.reads.get(), audit.commits.get()), before);
            }
            ReplicaMetadataStep::Retained(id) => assert!(fetched.contains_key(&id)),
            ReplicaMetadataStep::Complete => break,
        }
    }
    assert_eq!(fetched.len(), facts.len());
    assert!(fetched.values().all(|count| *count == 1));
    let after_fetch = (audit.reads.get(), audit.commits.get());
    for (mut observer, expected) in queued {
        for id in expected {
            assert_eq!(
                receiver.advance_replica_metadata(&mut observer, &incoming.0, &mut NoEntropy),
                Ok(ReplicaMetadataStep::Retained(id))
            );
        }
        assert_eq!(
            receiver.advance_replica_metadata(&mut observer, &incoming.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Complete)
        );
    }
    assert_eq!((audit.reads.get(), audit.commits.get()), after_fetch);
    assert_eq!(audit.commits.get() - before.1, facts.len());
    assert_eq!(
        receiver.kernel().unwrap().retained_fact_count(),
        facts.len() as u64
    );
    let reader = receiver
        .kernel()
        .unwrap()
        .open_read(
            &bob.caller(receiver.kernel().unwrap()),
            DOMAIN,
            RESOURCE,
            &[],
        )
        .unwrap();
    assert_eq!(
        CanonicalSet::new(
            receiver
                .kernel()
                .unwrap()
                .file_history(&reader)
                .unwrap()
                .versions()
                .to_vec()
        ),
        CanonicalSet::new(facts.iter().map(|fact| fact.id()).collect())
    );
    let before = (audit.reads.get(), audit.commits.get());
    assert_eq!(
        receiver.advance_replica_metadata(&mut round, &incoming.0, &mut NoEntropy),
        Ok(ReplicaMetadataStep::Complete)
    );
    incoming.1.close();
    assert_eq!(
        receiver.advance_replica_metadata(&mut round, &incoming.0, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
    drop(receiver);
    let mut recovered = ResourceSession::open(
        AuditedRepository {
            inner: repository,
            audit: audit.clone(),
        },
        STORE,
        store_key(),
        &mut Entropy(0xf3),
    )
    .unwrap();
    let (_, fresh) = connect(
        sender.kernel().unwrap(),
        &alice,
        recovered.kernel().unwrap(),
        &bob,
    );
    let intake = recovered
        .kernel()
        .unwrap()
        .open_replica_intake(&fresh.1, &fresh.0, target())
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    let mut resumed = recovered
        .begin_replica_metadata(intake, &fresh.0, &CanonicalSet::new(vec![head_id]))
        .unwrap();
    assert_eq!(
        recovered.advance_replica_metadata(&mut resumed, &fresh.0, &mut NoEntropy),
        Ok(ReplicaMetadataStep::Complete)
    );
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_dependency_receipts_cannot_revive_a_round_and_restart_uses_only_durable_candidates() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for committed in [false, true] {
        let fault = Rc::new(Cell::new(None));
        let (sender, mut receiver, repository, _) =
            sessions(&alice, &bob, |inner| FaultRepository {
                inner,
                fault: fault.clone(),
            });
        let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
        let child = file(sender.kernel().unwrap(), &alice, vec![root.id()], 2);
        let (_, incoming) = connect(
            sender.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let intake = receiver
            .kernel()
            .unwrap()
            .open_replica_intake(&incoming.1, &incoming.0, target())
            .unwrap();
        let seeds = CanonicalSet::new(vec![child.id()]);
        let mut round = receiver
            .begin_replica_metadata(intake, &incoming.0, &seeds)
            .unwrap();
        assert_eq!(
            receiver.advance_replica_metadata(&mut round, &incoming.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Fetch(child.id()))
        );
        assert_eq!(
            receiver.supply_replica_metadata(
                &mut round,
                &incoming.0,
                child.id(),
                child.original(),
                &mut NoEntropy
            ),
            Ok(ReplicaMetadataInput::WaitingDependencies)
        );
        assert_eq!(
            receiver.advance_replica_metadata(&mut round, &incoming.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Fetch(root.id()))
        );
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert_eq!(
            receiver.supply_replica_metadata(
                &mut round,
                &incoming.0,
                root.id(),
                root.original(),
                &mut Entropy(0xa0)
            ),
            Err(IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            }))
        );
        assert_eq!(
            receiver.advance_replica_metadata(&mut round, &incoming.0, &mut NoEntropy),
            Err(IntentError::RecoveryRequired)
        );
        let cold =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xf3))
                .unwrap();
        assert_eq!(
            cold.kernel().unwrap().retained_fact_count(),
            u64::from(committed)
        );
        drop(cold);
        receiver.recover(&mut Entropy(0xf4)).unwrap();
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 1);
        assert_eq!(
            receiver.advance_replica_metadata(&mut round, &incoming.0, &mut NoEntropy),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        drop(receiver);
        let mut recovered =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xf5))
                .unwrap();
        let (_, fresh) = connect(
            sender.kernel().unwrap(),
            &alice,
            recovered.kernel().unwrap(),
            &bob,
        );
        let intake = recovered
            .kernel()
            .unwrap()
            .open_replica_intake(&fresh.1, &fresh.0, target())
            .unwrap();
        let mut round = recovered
            .begin_replica_metadata(intake, &fresh.0, &seeds)
            .unwrap();
        assert_eq!(
            recovered.advance_replica_metadata(&mut round, &fresh.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Fetch(child.id()))
        );
        assert_eq!(
            recovered.supply_replica_metadata(
                &mut round,
                &fresh.0,
                child.id(),
                child.original(),
                &mut Entropy(0xa1)
            ),
            Ok(ReplicaMetadataInput::Retained)
        );
        assert_eq!(
            recovered.advance_replica_metadata(&mut round, &fresh.0, &mut NoEntropy),
            Ok(ReplicaMetadataStep::Complete)
        );
        assert_eq!(recovered.kernel().unwrap().retained_fact_count(), 2);
    }
}
