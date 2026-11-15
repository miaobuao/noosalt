use resource_core::ReplicaInventorySnapshot;
use resource_service::{
    ReplicaInventoryInput, ReplicaInventoryRound, ReplicaInventoryStep, ReplicaMetadataInput,
    ReplicaMetadataStep,
};
use resource_types::inventory::{InventoryNode, InventoryPrefix, InventoryProof};

use super::*;

fn inventory(session: &ResourceSession<impl Repository>, link: &Link) -> ReplicaInventorySnapshot {
    let kernel = session.kernel().unwrap();
    let view = kernel
        .open_replica_view(&link.1, &link.0, target(), &[])
        .unwrap();
    kernel
        .open_replica_inventory_snapshot(&view, &link.0, ResourceKind::File)
        .unwrap()
}

fn finish(
    receiver: &ResourceSession<impl Repository>,
    round: &mut ReplicaInventoryRound,
    connection: &AuthenticatedConnection,
    remote: (
        &ResourceSession<impl Repository>,
        &ReplicaInventorySnapshot,
        &AuthenticatedConnection,
    ),
) -> usize {
    let (sender, snapshot, outgoing) = remote;
    let mut requests = 0;
    let mut first: Option<InventoryProof> = None;
    let mut last: Option<InventoryProof> = None;
    loop {
        let step = receiver
            .advance_replica_inventory(round, connection)
            .unwrap();
        assert_eq!(
            receiver.advance_replica_inventory(round, connection),
            Ok(step)
        );
        let ReplicaInventoryStep::Probe(prefix) = step else {
            break;
        };
        if let Some(last) = &last {
            assert_eq!(
                receiver.supply_replica_inventory(round, connection, last.prefix, last),
                Ok(ReplicaInventoryInput::Duplicate)
            );
            assert_eq!(
                receiver.advance_replica_inventory(round, connection),
                Ok(step)
            );
        }
        let proof = sender
            .kernel()
            .unwrap()
            .replica_inventory_probe(snapshot, outgoing, prefix)
            .unwrap();
        if first.is_none() {
            let unrelated = InventoryPrefix::for_fact(
                FactId::from_object_id(ObjectId::from_bytes([0xff; 32])),
                256,
            )
            .unwrap();
            assert_ne!(prefix, unrelated);
            let unsolicited = sender
                .kernel()
                .unwrap()
                .replica_inventory_probe(snapshot, outgoing, unrelated)
                .unwrap();
            assert_eq!(
                receiver.supply_replica_inventory(round, connection, unrelated, &unsolicited),
                Err(IntentError::Rule(RuleError::WrongScope))
            );
            let mut corrupt = proof.clone();
            corrupt.node = InventoryNode::Empty;
            assert!(matches!(
                receiver.supply_replica_inventory(round, connection, prefix, &corrupt),
                Err(IntentError::Decode(_))
            ));
            assert_eq!(
                receiver.advance_replica_inventory(round, connection),
                Ok(step)
            );
            first = Some(proof.clone());
        }
        assert_eq!(
            receiver.supply_replica_inventory(round, connection, prefix, &proof),
            Ok(ReplicaInventoryInput::Expanded)
        );
        assert_eq!(
            receiver.supply_replica_inventory(round, connection, prefix, &proof),
            Ok(ReplicaInventoryInput::Duplicate)
        );
        last = Some(proof);
        requests += 1;
    }
    if let Some(last) = &last {
        assert_eq!(
            receiver.supply_replica_inventory(round, connection, last.prefix, last),
            Ok(ReplicaInventoryInput::Duplicate)
        );
        let first = first.as_ref().unwrap();
        if first.prefix != last.prefix {
            assert_eq!(
                receiver.supply_replica_inventory(round, connection, first.prefix, first),
                Err(IntentError::Rule(RuleError::WrongScope))
            );
        }
    }
    requests
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn sparse_inventory_hints_use_no_io_and_feed_the_ordinary_durable_metadata_round() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut sender, mut receiver, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
    let mut facts = vec![root];
    for ordinal in 2..=33 {
        facts.push(file(
            sender.kernel().unwrap(),
            &alice,
            vec![facts[0].id()],
            ordinal,
        ));
    }
    for (index, fact) in facts.iter().enumerate() {
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
        if index != 16 {
            receiver
                .retain_history_candidate(fact.original(), &mut Entropy(0x71))
                .unwrap();
        }
    }
    let extra = file(receiver.kernel().unwrap(), &alice, vec![facts[0].id()], 34);
    receiver
        .retain_history_candidate(extra.original(), &mut Entropy(0x72))
        .unwrap();
    let (out, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let remote = inventory(&sender, &out);
    let local = inventory(&receiver, &incoming);
    let commitment = sender
        .kernel()
        .unwrap()
        .replica_inventory_commitment(&remote, &out.0)
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    let checkpoint = receiver.kernel().unwrap().control_checkpoint();
    let mut round = receiver
        .begin_replica_inventory(local, &incoming.0, commitment)
        .unwrap();
    assert_eq!(round.target(), target());
    assert!(
        receiver
            .replica_inventory_difference(&round, &incoming.0)
            .unwrap()
            .is_none()
    );
    let requests = finish(
        &receiver,
        &mut round,
        &incoming.0,
        (&sender, &remote, &out.0),
    );
    assert!(requests < 14, "equal subtrees must be pruned: {requests}");
    let missing = receiver
        .replica_inventory_difference(&round, &incoming.0)
        .unwrap()
        .unwrap()
        .clone();
    assert_eq!(missing, CanonicalSet::new(vec![facts[16].id()]));
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
    assert_eq!(receiver.kernel().unwrap().control_checkpoint(), checkpoint);

    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let mut fetch = receiver
        .begin_replica_metadata(intake, &incoming.0, &missing)
        .unwrap();
    assert_eq!(
        receiver.advance_replica_metadata(&mut fetch, &incoming.0, &mut NoEntropy),
        Ok(ReplicaMetadataStep::Fetch(facts[16].id()))
    );
    assert_eq!(
        receiver.supply_replica_metadata(
            &mut fetch,
            &incoming.0,
            facts[16].id(),
            facts[16].original(),
            &mut Entropy(0xa0)
        ),
        Ok(ReplicaMetadataInput::Retained)
    );
    assert_eq!(
        receiver.advance_replica_metadata(&mut fetch, &incoming.0, &mut NoEntropy),
        Ok(ReplicaMetadataStep::Complete)
    );
    assert_eq!(audit.commits.get(), before.1 + 1);
    assert_eq!(
        receiver
            .replica_inventory_difference(&round, &incoming.0)
            .unwrap(),
        Some(&missing)
    );
    let local = inventory(&receiver, &incoming);
    let mut superset = receiver
        .begin_replica_inventory(local, &incoming.0, commitment)
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    finish(
        &receiver,
        &mut superset,
        &incoming.0,
        (&sender, &remote, &out.0),
    );
    assert!(
        receiver
            .replica_inventory_difference(&superset, &incoming.0)
            .unwrap()
            .unwrap()
            .as_slice()
            .is_empty()
    );
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pinned_roots_and_local_sets_survive_ordinary_arrivals_but_reject_replacement_claims() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut sender, mut receiver, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
    let child = file(sender.kernel().unwrap(), &alice, vec![root.id()], 2);
    for fact in [&root, &child] {
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
    }
    receiver
        .retain_history_candidate(root.original(), &mut Entropy(0x71))
        .unwrap();
    let (out, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let remote = inventory(&sender, &out);
    let commitment = sender
        .kernel()
        .unwrap()
        .replica_inventory_commitment(&remote, &out.0)
        .unwrap();
    for field in 0..5 {
        let mut changed = commitment;
        match field {
            0 => changed.scope.profile = ProtocolProfileId::from_bytes([0xff; 32]),
            1 => changed.scope.target.domain = AccessDomainId::from_bytes([0xff; 32]),
            2 => changed.scope.target.resource = ResourceId::from_bytes([0xff; 32]),
            3 => changed.scope.kind = ResourceKind::Directory,
            _ => {
                changed.scope.control =
                    DomainControlId::from_object_id(ObjectId::from_bytes([0xff; 32]))
            }
        }
        assert!(matches!(
            receiver.begin_replica_inventory(inventory(&receiver, &incoming), &incoming.0, changed),
            Err(IntentError::Rule(RuleError::WrongScope))
        ));
    }
    let mut round = receiver
        .begin_replica_inventory(inventory(&receiver, &incoming), &incoming.0, commitment)
        .unwrap();
    let prefix = InventoryPrefix::root();
    assert_eq!(
        receiver.advance_replica_inventory(&mut round, &incoming.0),
        Ok(ReplicaInventoryStep::Probe(prefix))
    );
    let late = file(sender.kernel().unwrap(), &alice, vec![root.id()], 3);
    sender
        .retain_history_candidate(late.original(), &mut Entropy(0x72))
        .unwrap();
    let replaced = inventory(&sender, &out);
    let substituted = sender
        .kernel()
        .unwrap()
        .replica_inventory_probe(&replaced, &out.0, prefix)
        .unwrap();
    assert!(matches!(
        receiver.supply_replica_inventory(&mut round, &incoming.0, prefix, &substituted),
        Err(IntentError::Decode(_))
    ));
    assert_eq!(
        receiver.advance_replica_inventory(&mut round, &incoming.0),
        Ok(ReplicaInventoryStep::Probe(prefix))
    );
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    receive(&mut receiver, &intake, &incoming, child.original()).unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    finish(
        &receiver,
        &mut round,
        &incoming.0,
        (&sender, &remote, &out.0),
    );
    let hints = receiver
        .replica_inventory_difference(&round, &incoming.0)
        .unwrap()
        .unwrap();
    assert_eq!(hints, &CanonicalSet::new(vec![child.id()]));
    let mut fetch = receiver
        .begin_replica_metadata(intake, &incoming.0, hints)
        .unwrap();
    assert_eq!(
        receiver.advance_replica_metadata(&mut fetch, &incoming.0, &mut NoEntropy),
        Ok(ReplicaMetadataStep::Complete)
    );
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
}

fn rejected_round(
    receiver: &ResourceSession<impl Repository>,
    round: &mut ReplicaInventoryRound,
    connection: &AuthenticatedConnection,
    proof: &InventoryProof,
    error: RuleError,
) {
    assert_eq!(
        receiver.advance_replica_inventory(round, connection),
        Err(IntentError::Rule(error.clone()))
    );
    assert_eq!(
        receiver.supply_replica_inventory(round, connection, proof.prefix, proof),
        Err(IntentError::Rule(error.clone()))
    );
    assert_eq!(
        receiver.replica_inventory_difference(round, connection),
        Err(IntentError::Rule(error))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_competing_genesis_or_pending_removal_invalidates_waiting_and_finished_differences() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for genesis in [true, false] {
        let audit = Audit::default();
        let (mut sender, mut receiver, repository, manager) =
            sessions(&alice, &bob, |inner| AuditedRepository {
                inner,
                audit: audit.clone(),
            });
        let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
        let child = file(sender.kernel().unwrap(), &alice, vec![root.id()], 2);
        for fact in [&root, &child] {
            sender
                .retain_history_candidate(fact.original(), &mut Entropy(0x70))
                .unwrap();
        }
        receiver
            .retain_history_candidate(root.original(), &mut Entropy(0x71))
            .unwrap();
        let (out, incoming) = connect(
            sender.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let remote = inventory(&sender, &out);
        let commitment = sender
            .kernel()
            .unwrap()
            .replica_inventory_commitment(&remote, &out.0)
            .unwrap();
        let proof = sender
            .kernel()
            .unwrap()
            .replica_inventory_probe(&remote, &out.0, InventoryPrefix::root())
            .unwrap();
        let mut waiting = receiver
            .begin_replica_inventory(inventory(&receiver, &incoming), &incoming.0, commitment)
            .unwrap();
        assert_eq!(
            receiver.advance_replica_inventory(&mut waiting, &incoming.0),
            Ok(ReplicaInventoryStep::Probe(InventoryPrefix::root()))
        );
        let mut done = receiver
            .begin_replica_inventory(inventory(&receiver, &incoming), &incoming.0, commitment)
            .unwrap();
        finish(
            &receiver,
            &mut done,
            &incoming.0,
            (&sender, &remote, &out.0),
        );
        let foreign =
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xe0)).unwrap();
        rejected_round(
            &foreign,
            &mut waiting,
            &incoming.0,
            &proof,
            RuleError::StaleGeneration,
        );
        assert_eq!(
            receiver.advance_replica_inventory(&mut waiting, &incoming.0),
            Ok(ReplicaInventoryStep::Probe(InventoryPrefix::root()))
        );
        if genesis {
            let competing = file(receiver.kernel().unwrap(), &alice, vec![], 3);
            receiver
                .retain_history_candidate(competing.original(), &mut Entropy(0x72))
                .unwrap();
        } else {
            let removal = domain_record(
                receiver.kernel().unwrap(),
                &alice,
                &manager,
                DomainChange::SetMember {
                    user: bob.subject.user,
                    role: None,
                },
                vec![root.id()],
                0x61,
            );
            receiver
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(removal)),
                    &mut Entropy(0x73),
                )
                .unwrap();
            assert!(
                receiver
                    .kernel()
                    .unwrap()
                    .check_device_session(&incoming.1, &incoming.0)
                    .is_ok()
            );
        }
        let before = (audit.reads.get(), audit.commits.get());
        for round in [&mut waiting, &mut done] {
            rejected_round(
                &receiver,
                round,
                &incoming.0,
                &proof,
                RuleError::StaleGeneration,
            );
        }
        assert_eq!((audit.reads.get(), audit.commits.get()), before);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn waiting_equal_and_completed_rounds_never_survive_session_reconnect_recovery_or_lock() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut sender, mut receiver, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
    let child = file(sender.kernel().unwrap(), &alice, vec![root.id()], 2);
    for fact in [&root, &child] {
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
    }
    receiver
        .retain_history_candidate(root.original(), &mut Entropy(0x71))
        .unwrap();
    for close in 0..4 {
        let (out, incoming) = connect(
            sender.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let remote = inventory(&sender, &out);
        let commitment = sender
            .kernel()
            .unwrap()
            .replica_inventory_commitment(&remote, &out.0)
            .unwrap();
        let proof = sender
            .kernel()
            .unwrap()
            .replica_inventory_probe(&remote, &out.0, InventoryPrefix::root())
            .unwrap();
        let mut waiting = receiver
            .begin_replica_inventory(inventory(&receiver, &incoming), &incoming.0, commitment)
            .unwrap();
        assert_eq!(
            receiver.advance_replica_inventory(&mut waiting, &incoming.0),
            Ok(ReplicaInventoryStep::Probe(InventoryPrefix::root()))
        );
        let mut complete = receiver
            .begin_replica_inventory(inventory(&receiver, &incoming), &incoming.0, commitment)
            .unwrap();
        finish(
            &receiver,
            &mut complete,
            &incoming.0,
            (&sender, &remote, &out.0),
        );
        let local = inventory(&receiver, &incoming);
        let equal = receiver
            .kernel()
            .unwrap()
            .replica_inventory_commitment(&local, &incoming.0)
            .unwrap();
        let mut equal = receiver
            .begin_replica_inventory(local, &incoming.0, equal)
            .unwrap();
        assert_eq!(
            receiver.advance_replica_inventory(&mut equal, &incoming.0),
            Ok(ReplicaInventoryStep::Complete)
        );
        let (connection, session) = incoming;
        let mut connection = Some(connection);
        let mut session = Some(session);
        let before = (audit.reads.get(), audit.commits.get());
        match close {
            0 => session.as_mut().unwrap().close(),
            1 => drop(session.take()),
            2 => connection.as_mut().unwrap().close(),
            _ => drop(connection.take()),
        }
        let (_, fresh) = connect(
            sender.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        for round in [&mut waiting, &mut complete, &mut equal] {
            for connection in connection.iter().chain([&fresh.0]) {
                rejected_round(
                    &receiver,
                    round,
                    connection,
                    &proof,
                    RuleError::StaleGeneration,
                );
            }
        }
        assert_eq!((audit.reads.get(), audit.commits.get()), before);
        let local = inventory(&receiver, &fresh);
        let root = receiver
            .kernel()
            .unwrap()
            .replica_inventory_commitment(&local, &fresh.0)
            .unwrap();
        let mut new = receiver
            .begin_replica_inventory(local, &fresh.0, root)
            .unwrap();
        assert_eq!(
            receiver.advance_replica_inventory(&mut new, &fresh.0),
            Ok(ReplicaInventoryStep::Complete)
        );
    }
    let (out, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let remote = inventory(&sender, &out);
    let commitment = sender
        .kernel()
        .unwrap()
        .replica_inventory_commitment(&remote, &out.0)
        .unwrap();
    let proof = sender
        .kernel()
        .unwrap()
        .replica_inventory_probe(&remote, &out.0, InventoryPrefix::root())
        .unwrap();
    let mut old = receiver
        .begin_replica_inventory(inventory(&receiver, &incoming), &incoming.0, commitment)
        .unwrap();
    receiver.recover(&mut Entropy(0xe0)).unwrap();
    rejected_round(
        &receiver,
        &mut old,
        &incoming.0,
        &proof,
        RuleError::StaleGeneration,
    );
    let (_, fresh) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let mut round = receiver
        .begin_replica_inventory(inventory(&receiver, &fresh), &fresh.0, commitment)
        .unwrap();
    receiver.lock().unwrap();
    rejected_round(&receiver, &mut round, &fresh.0, &proof, RuleError::Locked);
}
