use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::Waker;

use protocol_types::inventory::{InventoryIndex, InventoryNode, InventoryPrefix};

use super::invalidation::{Wakes, poll};
use super::*;

pub(super) fn page(
    kernel: &Kernel,
    snapshot: &ReplicaInventorySnapshot,
    connection: &AuthenticatedConnection,
    cursor: &ReplicaInventoryCursor,
) -> Result<Vec<FactId>, RuleError> {
    let output = kernel
        .replica_inventory_page(snapshot, connection, cursor, NonZeroUsize::MAX)
        .map(|page| page.facts.to_vec());
    let commitment = kernel.replica_inventory_commitment(snapshot, connection);
    let proof = kernel.replica_inventory_probe(snapshot, connection, InventoryPrefix::root());
    let subtree =
        kernel.replica_inventory_subtree_root(snapshot, connection, InventoryPrefix::root());
    let membership = kernel.replica_inventory_contains(
        snapshot,
        connection,
        FactId::from_object_id(ObjectId::from_bytes([0xff; 32])),
    );
    match &output {
        Err(error) if *error != RuleError::WrongScope => {
            assert_eq!(commitment, Err(error.clone()));
            assert_eq!(proof, Err(error.clone()));
            assert_eq!(subtree, Err(error.clone()));
            assert_eq!(membership, Err(error.clone()));
        }
        _ => {
            let commitment = commitment.unwrap();
            assert_eq!(commitment.scope.target, snapshot.target());
            assert_eq!(commitment.scope.kind, snapshot.kind());
            assert_eq!(subtree, Ok(commitment.root));
            assert!(membership.is_ok());
            assert_eq!(
                proof.unwrap().verify(&commitment, InventoryPrefix::root()),
                Ok(commitment.root)
            );
        }
    }
    output
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn paged_inventory_pins_one_canonical_set_and_rejects_even_identical_snapshot_cursors() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup_members(&alice, &bob);
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
    let view = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    let empty = kernel
        .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
        .unwrap();
    assert_eq!(empty.target(), TARGET);
    assert_eq!(empty.kind(), ResourceKind::File);
    let empty_cursor = empty.cursor();
    let result = kernel
        .replica_inventory_page(&empty, &connection, &empty_cursor, NonZeroUsize::MAX)
        .unwrap();
    assert!(result.complete && result.facts.is_empty());
    assert_eq!(page(&kernel, &empty, &connection, &result.next), Ok(vec![]));
    let mut empty_wait = empty.invalidated();
    let wakes = Arc::<Wakes>::default();
    let waker = Waker::from(wakes.clone());
    assert!(poll(&mut empty_wait, &waker).is_pending());
    let changes = Arc::<Wakes>::default();
    let change_waker = Waker::from(changes.clone());
    let mut empty_changed = empty.changed();
    assert!(poll(&mut empty_changed, &change_waker).is_pending());

    let root = file(&kernel, &alice, vec![], 1);
    let other = resource_fact(&kernel, &alice, OTHER, vec![], root.body().metadata.clone());
    kernel.retain_history_candidate(&other).unwrap();
    assert!(poll(&mut empty_wait, &waker).is_pending());
    assert!(poll(&mut empty_changed, &change_waker).is_pending());
    assert_eq!(changes.0.load(Ordering::Relaxed), 0);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    kernel.retain_history_candidate(&root).unwrap();
    assert!(poll(&mut empty_wait, &waker).is_ready());
    assert!(poll(&mut empty.invalidated(), &waker).is_ready());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(poll(&mut empty_changed, &change_waker).is_ready());
    assert!(poll(&mut empty.changed(), &change_waker).is_ready());
    assert!(changes.0.load(Ordering::Relaxed) > 0);
    assert_eq!(
        page(&kernel, &empty, &connection, &empty_cursor),
        Err(RuleError::StaleGeneration)
    );
    let mut ids = vec![root.id()];
    for ordinal in 2..=65 {
        let fact = file(&kernel, &alice, vec![root.id()], ordinal);
        kernel.retain_history_candidate(&fact).unwrap();
        ids.push(fact.id());
    }
    let ids = CanonicalSet::new(ids);
    let snapshot = kernel
        .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
        .unwrap();
    let identical = kernel
        .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
        .unwrap();
    let mut snapshot_wait = snapshot.invalidated();
    assert!(poll(&mut snapshot_wait, &waker).is_pending());
    let mut snapshot_changed = snapshot.changed();
    assert!(poll(&mut snapshot_changed, &change_waker).is_pending());
    let mut cancelled = snapshot.changed();
    assert!(poll(&mut cancelled, &change_waker).is_pending());
    drop(cancelled);
    let before_change = changes.0.load(Ordering::Relaxed);
    kernel.retain_history_candidate(&root).unwrap();
    assert!(poll(&mut snapshot_changed, &change_waker).is_pending());
    assert_eq!(changes.0.load(Ordering::Relaxed), before_change);
    let commitment = kernel
        .replica_inventory_commitment(&snapshot, &connection)
        .unwrap();
    assert_eq!(commitment.scope.profile, session.profile());
    assert_eq!(
        commitment.scope.control,
        kernel.authority(DOMAIN).unwrap().current_control().unwrap()
    );
    assert_eq!(
        commitment,
        InventoryIndex::new(commitment.scope, ids.clone()).commitment()
    );
    assert_eq!(
        commitment,
        kernel
            .replica_inventory_commitment(&identical, &connection)
            .unwrap()
    );
    let (reverse_connection, reverse_session) =
        device_session(&kernel, &bob, &alice, &mut Entropy(0xa0)).unwrap();
    let reverse_view = kernel
        .open_replica_view(&reverse_session, &reverse_connection, TARGET, &[])
        .unwrap();
    let reverse = kernel
        .open_replica_inventory_snapshot(&reverse_view, &reverse_connection, ResourceKind::File)
        .unwrap();
    assert_eq!(
        commitment,
        kernel
            .replica_inventory_commitment(&reverse, &reverse_connection)
            .unwrap()
    );
    let start = snapshot.cursor();
    assert_eq!(
        page(&kernel, &identical, &connection, &start),
        Err(RuleError::WrongScope)
    );
    let late = file(&kernel, &alice, vec![root.id()], 66);
    kernel.retain_history_candidate(&late).unwrap();
    assert!(poll(&mut snapshot_wait, &waker).is_pending());
    assert!(poll(&mut snapshot_changed, &change_waker).is_ready());
    assert!(poll(&mut snapshot.changed(), &change_waker).is_ready());
    assert_eq!(changes.0.load(Ordering::Relaxed), before_change + 1);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    let current = kernel
        .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
        .unwrap();
    let mut current_changed = current.changed();
    assert!(poll(&mut current_changed, &change_waker).is_pending());
    kernel.retain_history_candidate(&late).unwrap();
    assert!(poll(&mut current_changed, &change_waker).is_pending());
    assert_eq!(changes.0.load(Ordering::Relaxed), before_change + 1);
    for id in ids.as_slice() {
        assert_eq!(
            kernel.replica_inventory_contains(&snapshot, &connection, *id),
            Ok(true)
        );
    }
    assert_eq!(
        kernel.replica_inventory_contains(&snapshot, &connection, late.id()),
        Ok(false)
    );
    assert_eq!(
        kernel.replica_inventory_contains(&current, &connection, late.id()),
        Ok(true)
    );
    assert_ne!(
        commitment.root,
        kernel
            .replica_inventory_commitment(&current, &connection)
            .unwrap()
            .root
    );
    assert_eq!(
        commitment,
        kernel
            .replica_inventory_commitment(&snapshot, &connection)
            .unwrap()
    );
    let mut expected_current = ids.as_slice().to_vec();
    expected_current.push(late.id());
    assert_eq!(
        CanonicalSet::new(page(&kernel, &current, &connection, &current.cursor()).unwrap()),
        CanonicalSet::new(expected_current)
    );
    assert_eq!(
        page(&kernel, &current, &connection, &start),
        Err(RuleError::WrongScope)
    );
    drop(view);
    let checkpoint = kernel.control_checkpoint();
    let mut cursor = start.clone();
    let mut received = Vec::new();
    // The last demand overflows position + demand unless it is saturated.
    for demand in [1, 2, 7, usize::MAX] {
        let result = kernel
            .replica_inventory_page(
                &snapshot,
                &connection,
                &cursor,
                NonZeroUsize::new(demand).unwrap(),
            )
            .unwrap();
        let retry = kernel
            .replica_inventory_page(
                &snapshot,
                &connection,
                &cursor,
                NonZeroUsize::new(demand).unwrap(),
            )
            .unwrap();
        assert_eq!(result.facts, retry.facts);
        assert!(std::ptr::eq(result.facts.as_ptr(), retry.facts.as_ptr()));
        assert_eq!(result.complete, retry.complete);
        received.extend_from_slice(result.facts);
        cursor = result.next;
    }
    assert_eq!(received, ids.as_slice());
    assert!(!received.contains(&late.id()));
    let final_page = kernel
        .replica_inventory_page(&snapshot, &connection, &cursor, NonZeroUsize::MIN)
        .unwrap();
    assert!(final_page.complete && final_page.facts.is_empty());
    assert_eq!(page(&kernel, &snapshot, &connection, &start), Ok(received));
    assert_eq!(kernel.control_checkpoint(), checkpoint);

    let competing = file(&kernel, &alice, vec![], 67);
    kernel.retain_history_candidate(&competing).unwrap();
    assert!(poll(&mut current_changed, &change_waker).is_ready());
    assert!(poll(&mut snapshot_wait, &waker).is_ready());
    assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
    for snapshot in [&snapshot, &identical, &current] {
        assert_eq!(
            page(&kernel, snapshot, &connection, &snapshot.cursor()),
            Err(RuleError::StaleGeneration)
        );
    }
}

fn remote_only(
    local: (&Kernel, &ReplicaInventorySnapshot, &AuthenticatedConnection),
    remote: (&Kernel, &ReplicaInventorySnapshot, &AuthenticatedConnection),
) -> (CanonicalSet<FactId>, usize) {
    let (local, local_snapshot, local_connection) = local;
    let (remote, remote_snapshot, remote_connection) = remote;
    let here = local
        .replica_inventory_commitment(local_snapshot, local_connection)
        .unwrap();
    let there = remote
        .replica_inventory_commitment(remote_snapshot, remote_connection)
        .unwrap();
    if here.same_inventory(there).unwrap() {
        return (CanonicalSet::new(vec![]), 0);
    }
    let mut pending = vec![(InventoryPrefix::root(), there.root)];
    let mut missing = Vec::new();
    let mut requests = 0;
    while let Some((prefix, expected)) = pending.pop() {
        let local_proof = local
            .replica_inventory_probe(local_snapshot, local_connection, prefix)
            .unwrap();
        if local_proof.verify(&here, prefix).unwrap() == expected {
            continue;
        }
        let proof = remote
            .replica_inventory_probe(remote_snapshot, remote_connection, prefix)
            .unwrap();
        requests += 1;
        assert_eq!(proof.verify(&there, prefix), Ok(expected));
        match proof.node {
            InventoryNode::Empty => {}
            InventoryNode::Leaf(id) => {
                // Different roots can also mean a local superset. Check the
                // exact leaf rather than treating that difference as absence.
                let leaf = InventoryPrefix::for_fact(id, 256).unwrap();
                let proof = local
                    .replica_inventory_probe(local_snapshot, local_connection, leaf)
                    .unwrap();
                proof.verify(&here, leaf).unwrap();
                match proof.node {
                    InventoryNode::Empty => missing.push(id),
                    InventoryNode::Leaf(actual) => assert_eq!(actual, id),
                    InventoryNode::Branch { .. } => unreachable!(),
                }
            }
            InventoryNode::Branch { split, left, right } => {
                let [left_prefix, right_prefix] = split.children().unwrap();
                pending.extend([(right_prefix, right), (left_prefix, left)]);
            }
        }
    }
    (CanonicalSet::new(missing), requests)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn scoped_merkle_probes_find_sparse_differences_without_exporting_the_full_inventory() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut local, _) = setup_members(&alice, &bob);
    let (mut remote, _) = setup_members(&alice, &bob);
    let root = file(&remote, &alice, vec![], 1);
    local.retain_history_candidate(&root).unwrap();
    remote.retain_history_candidate(&root).unwrap();
    let mut omitted = None;
    for ordinal in 2..=129 {
        let candidate = file(&remote, &alice, vec![root.id()], ordinal);
        remote.retain_history_candidate(&candidate).unwrap();
        if ordinal == 65 {
            omitted = Some(candidate);
        } else {
            local.retain_history_candidate(&candidate).unwrap();
        }
    }
    let extra = file(&local, &alice, vec![root.id()], 130);
    local.retain_history_candidate(&extra).unwrap();
    let a = device_session(&local, &alice, &bob, &mut Entropy(0x90)).unwrap();
    let b = device_session(&remote, &bob, &alice, &mut Entropy(0x92)).unwrap();
    let a_view = local.open_replica_view(&a.1, &a.0, TARGET, &[]).unwrap();
    let b_view = remote.open_replica_view(&b.1, &b.0, TARGET, &[]).unwrap();
    let here = local
        .open_replica_inventory_snapshot(&a_view, &a.0, ResourceKind::File)
        .unwrap();
    let there = remote
        .open_replica_inventory_snapshot(&b_view, &b.0, ResourceKind::File)
        .unwrap();
    let checkpoints = (local.control_checkpoint(), remote.control_checkpoint());
    let (missing, requests) = remote_only((&local, &here, &a.0), (&remote, &there, &b.0));
    let omitted = omitted.unwrap();
    assert_eq!(missing, CanonicalSet::new(vec![omitted.id()]));
    assert!(
        requests < 20,
        "sparse changes must prune equal subtrees: {requests}"
    );
    assert_eq!(
        remote_only((&remote, &there, &b.0), (&remote, &there, &b.0)),
        (CanonicalSet::new(vec![]), 0)
    );
    local.retain_history_candidate(&omitted).unwrap();
    // The old snapshot stays fixed; a fresh one sees the retained original.
    assert_eq!(
        remote_only((&local, &here, &a.0), (&remote, &there, &b.0)).0,
        missing
    );
    let fresh = local
        .open_replica_inventory_snapshot(&a_view, &a.0, ResourceKind::File)
        .unwrap();
    assert_eq!(
        remote_only((&local, &fresh, &a.0), (&remote, &there, &b.0)).0,
        CanonicalSet::new(vec![])
    );
    assert_eq!(
        (local.control_checkpoint(), remote.control_checkpoint()),
        checkpoints
    );
    let mut changed = fresh.changed();
    let wakes = Arc::<Wakes>::default();
    let waker = Waker::from(wakes.clone());
    assert!(poll(&mut changed, &waker).is_pending());
    drop((fresh, here));
    assert!(poll(&mut changed, &waker).is_pending());
    drop(local);
    assert!(poll(&mut changed, &waker).is_ready());
    assert!(wakes.0.load(Ordering::Relaxed) > 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn final_inventory_pages_never_outlive_their_session_scope_lock_or_kernel_instance() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup_members(&alice, &bob);
    let root = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&root).unwrap();
    for close in 0..4 {
        let (connection, mut session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0x90 + close * 2)).unwrap();
        let view = kernel
            .open_replica_view(&session, &connection, TARGET, &[])
            .unwrap();
        let snapshot = kernel
            .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
            .unwrap();
        let mut changed = snapshot.changed();
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(poll(&mut changed, &waker).is_pending());
        let last = kernel
            .replica_inventory_page(
                &snapshot,
                &connection,
                &snapshot.cursor(),
                NonZeroUsize::MAX,
            )
            .unwrap();
        assert!(last.complete);
        let cursor = last.next;
        let mut connection = Some(connection);
        match close {
            0 => session.close(),
            1 => drop(session),
            2 => connection.as_mut().unwrap().close(),
            _ => drop(connection.take()),
        }
        assert!(poll(&mut changed, &waker).is_ready());
        assert!(wakes.0.load(Ordering::Relaxed) > 0);
        let (fresh_connection, fresh_session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0xa0 + close * 2)).unwrap();
        for connection in connection.iter().chain([&fresh_connection]) {
            assert_eq!(
                page(&kernel, &snapshot, connection, &cursor),
                Err(RuleError::StaleGeneration)
            );
        }
        assert!(
            kernel
                .open_replica_view(&fresh_session, &fresh_connection, TARGET, &[])
                .is_ok()
        );
    }
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0xb0)).unwrap();
    let view = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    let snapshot = kernel
        .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
        .unwrap();
    let cursor = snapshot.cursor();
    let mut changed = snapshot.changed();
    let waker = Waker::noop();
    assert!(poll(&mut changed, waker).is_pending());
    let foreign = Kernel::new(&mut Entropy(0xf1)).unwrap();
    assert_eq!(
        page(&foreign, &snapshot, &connection, &cursor),
        Err(RuleError::StaleGeneration)
    );
    kernel.lock().unwrap();
    assert!(poll(&mut changed, waker).is_ready());
    assert_eq!(
        page(&kernel, &snapshot, &connection, &cursor),
        Err(RuleError::Locked)
    );
    kernel.unlock(alice.subject(), &alice.device).unwrap();
    assert_eq!(
        page(&kernel, &snapshot, &connection, &cursor),
        Err(RuleError::StaleGeneration)
    );
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0xc0)).unwrap();
    let mut snapshots = Vec::new();
    for resource in [RESOURCE, OTHER] {
        let view = kernel
            .open_replica_view(
                &session,
                &connection,
                ResourceRef {
                    domain: DOMAIN,
                    resource,
                },
                &[],
            )
            .unwrap();
        snapshots.push(
            kernel
                .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
                .unwrap(),
        );
    }
    let missing = file(&kernel, &alice, vec![root.id()], 2);
    let seal = seal_facts(&[&root, &missing]);
    let removal = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        &seal,
        0x61,
    );
    kernel.observe_domain(DOMAIN, &removal).unwrap();
    assert!(kernel.check_device_session(&session, &connection).is_ok());
    for snapshot in snapshots {
        assert!(poll(&mut snapshot.changed(), waker).is_ready());
        assert_eq!(
            page(&kernel, &snapshot, &connection, &snapshot.cursor()),
            Err(RuleError::StaleGeneration)
        );
    }
}
