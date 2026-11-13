use super::*;

fn user(index: u32) -> UserId {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    UserId::from_bytes(bytes)
}

fn domain(index: u32) -> AccessDomainId {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    AccessDomainId::from_bytes(bytes)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn large_scope_reads_share_one_marker_and_identity_updates_visit_only_dependents() {
    let mut index = ScopeDependencies::default();
    let shared = domain(0);
    index.bind(shared, (0..10_000).map(user).collect());
    let overlap = domain(1);
    index.bind(overlap, BTreeSet::from([user(4), user(5)]));
    for id in 2..1_002 {
        index.bind(domain(id), BTreeSet::from([user(10_000 + id)]));
    }

    let before: BTreeMap<_, _> = index
        .scopes
        .keys()
        .map(|id| (*id, index.revision(*id).unwrap().clone()))
        .collect();
    let outputs: Vec<_> = (0..10_000)
        .map(|_| index.revision(shared).unwrap().clone())
        .collect();
    let current = index.revision(shared).unwrap();
    assert!(outputs.iter().all(|revision| revision == current));
    assert_eq!(Arc::strong_count(&current.0), 10_002);
    assert_eq!(
        index.affected(user(4)).collect::<Vec<_>>(),
        [shared, overlap]
    );
    assert_eq!(index.affected(user(99_999)).count(), 0);

    index.invalidate(user(4));
    for (id, previous) in &before {
        assert_eq!(
            index.revision(*id) == Some(previous),
            ![shared, overlap].contains(id)
        );
    }
    assert!(
        outputs
            .iter()
            .all(|old| old != index.revision(shared).unwrap())
    );
    let changed = index.revision(shared).unwrap().clone();
    index.invalidate(user(4));
    assert_ne!(index.revision(shared).unwrap(), &changed);
    index.invalidate(user(99_999));
    assert_eq!(index.revision(domain(2)), before.get(&domain(2)));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rebinding_drops_old_edges_without_reviving_an_earlier_revision() {
    let mut index = ScopeDependencies::default();
    let first = domain(0);
    let second = domain(1);
    let original_users = BTreeSet::from([user(0), user(1)]);
    index.bind(first, original_users.clone());
    index.bind(second, BTreeSet::from([user(1)]));
    let original = index.revision(first).unwrap().clone();
    index.bind(first, original_users.clone());
    assert_eq!(index.revision(first), Some(&original));

    index.bind(first, BTreeSet::from([user(0), user(2)]));
    let removed = index.revision(first).unwrap().clone();
    assert_ne!(original, removed);
    assert_eq!(index.affected(user(1)).collect::<Vec<_>>(), [second]);
    index.invalidate(user(1));
    assert_eq!(index.revision(first), Some(&removed));

    index.bind(first, original_users);
    assert_ne!(index.revision(first), Some(&original));
    assert_ne!(index.revision(first), Some(&removed));
    assert!(!index.dependents.contains_key(&user(2)));
    assert_eq!(index.affected(user(1)).collect::<Vec<_>>(), [first, second]);
    let restored = index.revision(first).unwrap().clone();
    index.invalidate(user(1));
    assert_ne!(index.revision(first), Some(&restored));
}
