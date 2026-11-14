use std::num::NonZeroUsize;

use super::*;

pub(super) fn page(
    kernel: &Kernel,
    snapshot: &ReplicaInventorySnapshot,
    connection: &AuthenticatedConnection,
    cursor: &ReplicaInventoryCursor,
) -> Result<Vec<FactId>, RuleError> {
    kernel
        .replica_inventory_page(snapshot, connection, cursor, NonZeroUsize::MAX)
        .map(|page| page.facts.to_vec())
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

    let root = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&root).unwrap();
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
    let start = snapshot.cursor();
    assert_eq!(
        page(&kernel, &identical, &connection, &start),
        Err(RuleError::WrongScope)
    );
    let late = file(&kernel, &alice, vec![root.id()], 66);
    kernel.retain_history_candidate(&late).unwrap();
    let current = kernel
        .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
        .unwrap();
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
    for snapshot in [&snapshot, &identical, &current] {
        assert_eq!(
            page(&kernel, snapshot, &connection, &snapshot.cursor()),
            Err(RuleError::StaleGeneration)
        );
    }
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
    let foreign = Kernel::new(&mut Entropy(0xf1)).unwrap();
    assert_eq!(
        page(&foreign, &snapshot, &connection, &cursor),
        Err(RuleError::StaleGeneration)
    );
    kernel.lock().unwrap();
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
        assert_eq!(
            page(&kernel, &snapshot, &connection, &snapshot.cursor()),
            Err(RuleError::StaleGeneration)
        );
    }
}
