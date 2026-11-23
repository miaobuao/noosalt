use protocol_crypto::EntropyUnavailable;
use protocol_types::AccessDomainId;
use protocol_types::cipher::{CipherHeaderV1, CipherKind, CipherProfile, ObjectNonce};
use protocol_types::codec::WireValue;

use super::*;

struct Entropy(u8);
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        Ok(())
    }
}

// Public reference-graph fixtures, not authenticated private file manifests.
fn object(seed: u8, children: Vec<ObjectId>) -> CipherObjectV1 {
    CipherObjectV1 {
        header: CipherHeaderV1 {
            kind: if children.is_empty() {
                CipherKind::DataChunk
            } else {
                CipherKind::ManifestBranch
            },
            domain_id: AccessDomainId::from_bytes([0x41; 32]),
            cipher_profile: CipherProfile::from_canonical_bytes(&[1]).unwrap(),
            plaintext_length: 0,
            storage_children: CanonicalSet::new(children),
            nonce: ObjectNonce::from_bytes([seed; 24]),
        },
        ciphertext: vec![seed; 16],
    }
}

fn root(seed: u8, reason: ProtectionReason, objects: Vec<ObjectId>) -> ProtectionRoot {
    ProtectionRoot {
        id: RetentionRootId::from_bytes([seed; 32]),
        reason,
        objects: CanonicalSet::new(objects),
    }
}

fn ids(objects: &[&CipherObjectV1]) -> CanonicalSet<ObjectId> {
    CanonicalSet::new(objects.iter().map(|object| object.id()).collect())
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_obligation_is_monotonic_and_missing_closures_never_imply_permission_to_collect() {
    let leaf = object(1, vec![]);
    let branch = object(2, vec![leaf.id()]);
    let cache = object(3, vec![]);
    let all = ids(&[&leaf, &branch, &cache]);
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for reason in [
        ProtectionReason::UnfinishedOperation,
        ProtectionReason::LocalOriginal,
        ProtectionReason::RetainedHistory,
        ProtectionReason::OfflineAvailability,
        ProtectionReason::RecoveryMaterial,
    ] {
        for order in orders {
            let mut retention = Retention::new(&mut Entropy(1)).unwrap();
            retention.record_object(&cache).unwrap();
            let protected = root(1, reason, vec![branch.id()]);
            for step in order {
                match step {
                    0 => retention.protect(protected.clone()).unwrap(),
                    1 => {
                        retention.record_object(&branch).unwrap();
                    }
                    _ => {
                        retention.record_object(&leaf).unwrap();
                    }
                }
                if !retention.unresolved.is_empty() {
                    assert!(matches!(
                        retention.evaluate(&ids(&[&cache])),
                        Err(RetentionError::IncompleteClosure(_))
                    ));
                }
            }
            assert_eq!(
                retention
                    .evaluate(&all)
                    .unwrap()
                    .objects()
                    .collect::<Vec<_>>(),
                [cache.id()]
            );
            let generation = retention.generation();
            retention.protect(protected.clone()).unwrap();
            assert_eq!(retention.generation(), generation);
            let mut conflict = protected;
            conflict.objects = CanonicalSet::new(vec![cache.id()]);
            assert_eq!(
                retention.protect(conflict),
                Err(RetentionError::RootConflict)
            );
            assert_eq!(retention.generation(), generation);
            retention
                .extend(RetentionRootId::from_bytes([1; 32]), &ids(&[&cache]))
                .unwrap();
            assert!(retention.evaluate(&all).unwrap().objects().len() == 0);
            assert_eq!(
                retention.complete_operation(RetentionRootId::from_bytes([1; 32])),
                if matches!(
                    reason,
                    ProtectionReason::UnfinishedOperation | ProtectionReason::LocalOriginal
                ) {
                    Ok(())
                } else {
                    Err(RetentionError::InvalidRootTransition)
                }
            );
            assert!(retention.evaluate(&all).unwrap().objects().len() == 0);
            assert!(matches!(
                retention.evaluate(&CanonicalSet::new(vec![ObjectId::from_bytes([0xff; 32])])),
                Err(RetentionError::MissingObject(_))
            ));
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn leases_count_shared_dag_edges_once_and_release_neither_other_readers_nor_roots() {
    let shared = object(1, vec![]);
    let left = object(2, vec![shared.id()]);
    let right = object(3, vec![shared.id()]);
    let top = object(4, vec![left.id(), right.id()]);
    let all = ids(&[&shared, &left, &right, &top]);
    let mut retention = Retention::new(&mut Entropy(1)).unwrap();
    for object in [&top, &left, &right, &shared] {
        retention.record_object(object).unwrap();
    }
    let first = retention.acquire(top.id()).unwrap();
    let second = retention.acquire(top.id()).unwrap();
    assert_eq!(retention.objects[&top.id()].references, 2);
    assert_eq!(retention.objects[&shared.id()].references, 2);
    assert!(retention.evaluate(&all).unwrap().objects().len() == 0);
    retention.release(first).unwrap();
    retention.check_lease(&second).unwrap();
    assert!(retention.evaluate(&all).unwrap().objects().len() == 0);
    retention.release(second).unwrap();
    assert_eq!(
        retention
            .evaluate(&all)
            .unwrap()
            .objects()
            .collect::<Vec<_>>(),
        all.as_slice()
    );
    assert!(
        retention
            .objects
            .values()
            .all(|entry| entry.references == 0)
    );
    let lease = retention.acquire(top.id()).unwrap();
    retention
        .protect(root(1, ProtectionReason::LocalOriginal, vec![top.id()]))
        .unwrap();
    retention.release(lease).unwrap();
    assert!(retention.evaluate(&all).unwrap().objects().len() == 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn dropped_leases_reap_only_their_own_shared_edges_and_invalidate_pre_acquisition_plans() {
    let shared = object(1, vec![]);
    let left = object(2, vec![shared.id()]);
    let right = object(3, vec![shared.id()]);
    let top = object(4, vec![left.id(), right.id()]);
    let all = ids(&[&shared, &left, &right, &top]);
    let mut retention = Retention::new(&mut Entropy(1)).unwrap();
    for object in [&shared, &left, &right, &top] {
        retention.record_object(object).unwrap();
    }
    let stale = retention.evaluate(&all).unwrap();
    let reader = retention.acquire(top.id()).unwrap();
    for _ in 0..1024 {
        let abandoned = retention.acquire(top.id()).unwrap();
        assert_eq!(retention.leases.len(), 2);
        drop(abandoned);
        assert_eq!(retention.objects[&top.id()].references, 2);
        assert_eq!(retention.reap_dropped_leases(), Ok(1));
        retention.check_lease(&reader).unwrap();
        assert_eq!(retention.objects[&top.id()].references, 1);
        assert_eq!(retention.objects[&shared.id()].references, 2);
    }
    drop(reader);
    // Dropping only enqueues cleanup. Mutations happen on the original owner.
    assert_eq!(retention.evaluate(&all).unwrap().objects().len(), 0);
    assert!(matches!(
        retention.begin_collection(stale),
        Err(RetentionError::StalePlan)
    ));
    assert!(retention.leases.is_empty());
    assert_eq!(retention.evaluate(&all).unwrap().objects().len(), 4);
    let reader = retention.acquire(top.id()).unwrap();
    retention
        .protect(root(
            1,
            ProtectionReason::RetainedHistory,
            vec![shared.id()],
        ))
        .unwrap();
    drop(reader);
    assert_eq!(retention.reap_dropped_leases(), Ok(1));
    assert_eq!(
        retention
            .evaluate(&all)
            .unwrap()
            .objects()
            .collect::<Vec<_>>(),
        ids(&[&left, &right, &top]).as_slice()
    );
    assert_eq!(retention.objects[&shared.id()].references, 1);
    let generation = retention.generation();
    assert_eq!(retention.reap_dropped_leases(), Ok(0));
    assert_eq!(retention.generation(), generation);
    // Acquiring the next reader drains abandoned guards without scanning the
    // full live-lease index or requiring a GC/recovery task between reads.
    drop(retention.acquire(top.id()).unwrap());
    let next = retention.acquire(top.id()).unwrap();
    assert_eq!(retention.leases.len(), 1);
    retention.release(next).unwrap();
    assert_eq!(retention.reap_dropped_leases(), Ok(0));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn lease_cleanup_stays_with_its_original_owner_and_failed_release_never_loses_pending_work() {
    let leaf = object(1, vec![]);
    let mut first = Retention::new(&mut Entropy(1)).unwrap();
    let mut replacement = Retention::new(&mut Entropy(1)).unwrap();
    for retention in [&mut first, &mut replacement] {
        retention.record_object(&leaf).unwrap();
    }
    let old = first.acquire(leaf.id()).unwrap();
    let fresh = replacement.acquire(leaf.id()).unwrap();
    // Even identical entropy, IDs and generation cannot alias runtime owners.
    assert_eq!(
        replacement.check_lease(&old),
        Err(RetentionError::StaleLease)
    );
    drop(first);
    drop(old);
    assert_eq!(replacement.reap_dropped_leases(), Ok(0));
    replacement.check_lease(&fresh).unwrap();
    let generation = replacement.generation();
    replacement.generation = u64::MAX;
    assert_eq!(
        replacement.release(fresh),
        Err(RetentionError::CounterExhausted)
    );
    for _ in 0..2 {
        assert_eq!(
            replacement.reap_dropped_leases(),
            Err(RetentionError::CounterExhausted)
        );
        assert_eq!(replacement.objects[&leaf.id()].references, 1);
        assert_eq!(replacement.leases.len(), 1);
    }
    replacement.generation = generation;
    assert_eq!(replacement.reap_dropped_leases(), Ok(1));
    assert_eq!(replacement.reap_dropped_leases(), Ok(0));
    assert_eq!(
        replacement
            .evaluate(&ids(&[&leaf]))
            .unwrap()
            .objects()
            .len(),
        1
    );
    let first = replacement.acquire(leaf.id()).unwrap();
    let second = replacement.acquire(leaf.id()).unwrap();
    let generation = replacement.generation();
    drop((first, second));
    replacement.generation = u64::MAX - 1;
    assert_eq!(
        replacement.reap_dropped_leases(),
        Err(RetentionError::CounterExhausted)
    );
    assert_eq!(replacement.leases.len(), 1);
    assert_eq!(replacement.objects[&leaf.id()].references, 1);
    replacement.generation = generation + 1;
    assert_eq!(replacement.reap_dropped_leases(), Ok(1));
    assert_eq!(replacement.reap_dropped_leases(), Ok(0));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn cancellation_can_enqueue_while_the_retention_owner_is_shared_immutably() {
    let leaf = object(1, vec![]);
    let mut retention = Retention::new(&mut Entropy(1)).unwrap();
    retention.record_object(&leaf).unwrap();
    let active = retention.acquire(leaf.id()).unwrap();
    let cancelled = (0..64)
        .map(|_| retention.acquire(leaf.id()).unwrap())
        .collect::<Vec<_>>();
    let shared = &retention;
    std::thread::scope(|scope| {
        let cancelled = scope.spawn(move || drop(cancelled));
        shared.check_lease(&active).unwrap();
        cancelled.join().unwrap();
    });
    assert_eq!(retention.reap_dropped_leases(), Ok(64));
    retention.check_lease(&active).unwrap();
    assert_eq!(
        retention.evaluate(&ids(&[&leaf])).unwrap().objects().len(),
        0
    );
    retention.release(active).unwrap();
    assert_eq!(retention.reap_dropped_leases(), Ok(0));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn collection_rechecks_generations_and_deleting_rejects_new_leases_roots_and_references() {
    let leaf = object(1, vec![]);
    let parent = object(2, vec![leaf.id()]);
    let cache = object(3, vec![]);
    let mut retention = Retention::new(&mut Entropy(1)).unwrap();
    for object in [&leaf, &parent, &cache] {
        retention.record_object(object).unwrap();
    }
    let all = ids(&[&leaf, &parent, &cache]);
    let plan = retention.evaluate(&all).unwrap();
    let lease = retention.acquire(parent.id()).unwrap();
    assert!(matches!(
        retention.begin_collection(plan),
        Err(RetentionError::StalePlan)
    ));
    assert_eq!(
        retention
            .evaluate(&all)
            .unwrap()
            .objects()
            .collect::<Vec<_>>(),
        [cache.id()]
    );
    retention.release(lease).unwrap();
    retention
        .protect(root(
            1,
            ProtectionReason::RecoveryMaterial,
            vec![cache.id()],
        ))
        .unwrap();
    let plan = retention.evaluate(&all).unwrap();
    assert_eq!(plan.objects().len(), 2);
    let tickets = retention.begin_collection(plan).unwrap();
    let generation = retention.generation();
    assert!(
        matches!(retention.acquire(leaf.id()), Err(RetentionError::ObjectDeleting(id)) if id == leaf.id())
    );
    assert_eq!(
        retention.protect(root(
            2,
            ProtectionReason::OfflineAvailability,
            vec![parent.id()]
        )),
        Err(RetentionError::ObjectDeleting(parent.id()))
    );
    assert_eq!(
        retention.extend(RetentionRootId::from_bytes([1; 32]), &ids(&[&leaf])),
        Err(RetentionError::ObjectDeleting(leaf.id()))
    );
    let new_parent = object(4, vec![leaf.id()]);
    assert_eq!(
        retention.record_object(&new_parent),
        Err(RetentionError::ObjectDeleting(leaf.id()))
    );
    assert_eq!(retention.generation(), generation);
    let old = retention.resume_deletion(leaf.id()).unwrap();
    for ticket in tickets {
        retention.finish_deletion(ticket).unwrap();
    }
    assert_eq!(retention.object_state(leaf.id()), ObjectState::Missing);
    retention.record_object(&leaf).unwrap();
    assert_eq!(
        retention.finish_deletion(old),
        Err(RetentionError::StaleDeletion)
    );
    assert_eq!(retention.object_state(leaf.id()), ObjectState::Present);
    assert_eq!(
        retention
            .evaluate(&ids(&[&leaf]))
            .unwrap()
            .objects()
            .collect::<Vec<_>>(),
        [leaf.id()]
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn incomplete_references_fail_closed_without_partially_extending_roots_and_capabilities_do_not_cross_instances()
 {
    let leaf = object(1, vec![]);
    let mut first = Retention::new(&mut Entropy(1)).unwrap();
    let mut second = Retention::new(&mut Entropy(2)).unwrap();
    for retention in [&mut first, &mut second] {
        retention.record_object(&leaf).unwrap();
    }
    let plan = first.evaluate(&ids(&[&leaf])).unwrap();
    assert!(matches!(
        second.begin_collection(plan),
        Err(RetentionError::StalePlan)
    ));
    let lease = first.acquire(leaf.id()).unwrap();
    assert_eq!(second.check_lease(&lease), Err(RetentionError::StaleLease));
    first.release(lease).unwrap();
    let plan = first.evaluate(&ids(&[&leaf])).unwrap();
    let ticket = first.begin_collection(plan).unwrap().pop().unwrap();
    assert_eq!(
        second.finish_deletion(ticket),
        Err(RetentionError::StaleDeletion)
    );

    let missing = ObjectId::from_bytes([0xff; 32]);
    let branch = object(2, vec![leaf.id(), missing]);
    second.record_object(&branch).unwrap();
    let lease = second.acquire(branch.id()).unwrap();
    assert!(
        matches!(second.evaluate(&ids(&[&leaf])), Err(RetentionError::IncompleteClosure(id)) if id == missing)
    );
    second.release(lease).unwrap();
    assert_eq!(
        second
            .evaluate(&ids(&[&leaf, &branch]))
            .unwrap()
            .objects()
            .len(),
        2
    );
    second.generation = u64::MAX;
    assert_eq!(
        second.protect(root(
            1,
            ProtectionReason::UnfinishedOperation,
            vec![branch.id()]
        )),
        Err(RetentionError::CounterExhausted)
    );
    assert!(second.roots.is_empty());
    assert!(second.unresolved.is_empty());
    assert!(second.objects.values().all(|entry| entry.references == 0));
    let plan = second.evaluate(&ids(&[&leaf])).unwrap();
    assert!(matches!(
        second.begin_collection(plan),
        Err(RetentionError::CounterExhausted)
    ));
    assert_eq!(second.object_state(leaf.id()), ObjectState::Present);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unrelated_reads_do_not_starve_collection_but_unknown_closures_and_overlapping_plans_stop_it() {
    let first = object(1, vec![]);
    let second = object(2, vec![]);
    let active = object(3, vec![]);
    let mut retention = Retention::new(&mut Entropy(1)).unwrap();
    for object in [&first, &second, &active] {
        retention.record_object(object).unwrap();
    }
    let first_plan = retention.evaluate(&ids(&[&first])).unwrap();
    let overlap = retention.evaluate(&ids(&[&first])).unwrap();
    let second_plan = retention.evaluate(&ids(&[&second])).unwrap();
    let lease = retention.acquire(active.id()).unwrap();
    let first_ticket = retention
        .begin_collection(first_plan)
        .unwrap()
        .pop()
        .unwrap();
    assert!(matches!(
        retention.begin_collection(overlap),
        Err(RetentionError::StalePlan)
    ));
    let second_ticket = retention
        .begin_collection(second_plan)
        .unwrap()
        .pop()
        .unwrap();
    retention.check_lease(&lease).unwrap();
    retention.release(lease).unwrap();
    retention.finish_deletion(first_ticket).unwrap();
    retention.finish_deletion(second_ticket).unwrap();
    let plan = retention.evaluate(&ids(&[&active])).unwrap();
    retention
        .protect(root(
            1,
            ProtectionReason::UnfinishedOperation,
            vec![ObjectId::from_bytes([0xff; 32])],
        ))
        .unwrap();
    assert!(matches!(
        retention.begin_collection(plan),
        Err(RetentionError::StalePlan)
    ));
    assert_eq!(retention.object_state(active.id()), ObjectState::Present);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn deep_graphs_use_an_explicit_stack_and_small_updates_do_not_rescan_protected_history() {
    let mut retention = Retention::new(&mut Entropy(1)).unwrap();
    let mut top = object(1, vec![]);
    retention.record_object(&top).unwrap();
    for depth in 0_u32..4096 {
        top = object(depth.to_le_bytes()[0], vec![top.id()]);
        retention.record_object(&top).unwrap();
    }
    let lease = retention.acquire(top.id()).unwrap();
    retention.release(lease).unwrap();
    assert!(
        retention
            .objects
            .values()
            .all(|entry| entry.references == 0)
    );
    retention
        .protect(root(1, ProtectionReason::LocalOriginal, vec![top.id()]))
        .unwrap();
    let new_chunk = object(2, vec![]);
    retention.record_object(&new_chunk).unwrap();
    let next = object(3, vec![top.id(), new_chunk.id()]);
    retention.record_object(&next).unwrap();
    retention.visits.set(0);
    retention
        .protect(root(2, ProtectionReason::LocalOriginal, vec![next.id()]))
        .unwrap();
    assert_eq!(retention.visits.get(), 3);
    assert_eq!(retention.objects.len(), 4099);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retention_recovery_encoding_is_strict_and_contains_neither_body_bytes_nor_runtime_capabilities()
{
    let leaf = object(1, vec![]);
    let mut branch = object(2, vec![leaf.id()]);
    branch.ciphertext = b"not-in-the-index".to_vec();
    let cache = object(3, vec![]);
    let changes = [
        RetentionTransition::Protect(root(
            1,
            ProtectionReason::UnfinishedOperation,
            vec![branch.id()],
        )),
        RetentionTransition::Extend {
            root: RetentionRootId::from_bytes([1; 32]),
            objects: ids(&[&leaf]),
        },
        RetentionTransition::RecordObject(ObjectDescriptor::of(&branch).unwrap()),
        RetentionTransition::RecordObject(ObjectDescriptor::of(&leaf).unwrap()),
        RetentionTransition::CompleteOperation(RetentionRootId::from_bytes([1; 32])),
        RetentionTransition::RecordObject(ObjectDescriptor::of(&cache).unwrap()),
        RetentionTransition::BeginCollection(ids(&[&cache])),
        RetentionTransition::FinishDeletion(cache.id()),
    ];
    let mut first = Retention::new(&mut Entropy(1)).unwrap();
    let mut second = Retention::new(&mut Entropy(2)).unwrap();
    for change in changes {
        let bytes = change.to_canonical_bytes();
        let decoded = RetentionTransition::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded, change);
        for length in 0..bytes.len() {
            assert!(RetentionTransition::from_canonical_bytes(&bytes[..length]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(RetentionTransition::from_canonical_bytes(&trailing).is_err());
        let mut unknown = bytes.clone();
        unknown[1] = 23;
        assert!(RetentionTransition::from_canonical_bytes(&unknown).is_err());
        change.apply(&mut first).unwrap();
        decoded.apply(&mut second).unwrap();
    }
    let all = ids(&[&leaf, &branch]);
    assert_eq!(first.evaluate(&all).unwrap().objects().len(), 0);
    assert_eq!(second.evaluate(&all).unwrap().objects().len(), 0);
    assert_eq!(first.object_state(cache.id()), ObjectState::Missing);
    assert_eq!(second.object_state(cache.id()), ObjectState::Missing);
    assert_eq!(first.pending_deletions().len(), 0);
    assert!(
        RetentionTransition::from_canonical_bytes(
            &RetentionTransition::BeginCollection(CanonicalSet::new(vec![])).to_canonical_bytes()
        )
        .is_err()
    );
    assert!(
        RetentionTransition::from_canonical_bytes(
            &RetentionTransition::FinishDeletionBatch(CanonicalSet::new(vec![]))
                .to_canonical_bytes()
        )
        .is_err()
    );
    // Batch deletion completion transition roundtrips and deletes multiple objects atomically.
    let c1 = object(4, vec![]);
    let c2 = object(5, vec![]);
    let batch_ids = ids(&[&c1, &c2]);
    for change in [
        RetentionTransition::RecordObject(ObjectDescriptor::of(&c1).unwrap()),
        RetentionTransition::RecordObject(ObjectDescriptor::of(&c2).unwrap()),
        RetentionTransition::BeginCollection(batch_ids.clone()),
        RetentionTransition::FinishDeletionBatch(batch_ids),
    ] {
        let bytes = change.to_canonical_bytes();
        let decoded = RetentionTransition::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded, change);
        change.apply(&mut first).unwrap();
        decoded.apply(&mut second).unwrap();
    }
    assert_eq!(first.object_state(c1.id()), ObjectState::Missing);
    assert_eq!(first.object_state(c2.id()), ObjectState::Missing);
    assert_eq!(second.object_state(c1.id()), ObjectState::Missing);
    assert_eq!(second.object_state(c2.id()), ObjectState::Missing);
    assert_eq!(first.pending_deletions().len(), 0);
    let descriptor = ObjectDescriptor::of(&branch).unwrap().to_canonical_bytes();
    assert!(
        !descriptor
            .windows(branch.ciphertext.len())
            .any(|window| window == branch.ciphertext)
    );
    let mut unsupported = root(1, ProtectionReason::LocalOriginal, vec![]).to_canonical_bytes();
    unsupported[1] = 2;
    assert!(ProtectionRoot::from_canonical_bytes(&unsupported).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn snapshot_state_and_restore_snapshot_preserve_closures_roots_and_pending_deletions() {
    let leaf = object(10, vec![]);
    let branch = object(11, vec![leaf.id()]);
    let cache = object(12, vec![]);
    let missing_id = ObjectId::from_bytes([0xee; 32]);

    let mut original = Retention::new(&mut Entropy(1)).unwrap();
    original.record_object(&leaf).unwrap();
    original.record_object(&branch).unwrap();
    original.record_object(&cache).unwrap();
    original
        .protect(root(1, ProtectionReason::LocalOriginal, vec![branch.id()]))
        .unwrap();

    // Begin deletion of cache BEFORE introducing an unresolved root reference!
    let plan = original.evaluate(&ids(&[&leaf, &branch, &cache])).unwrap();
    assert_eq!(plan.objects().collect::<Vec<_>>(), [cache.id()]);
    original.begin_collection(plan).unwrap();
    assert_eq!(original.object_state(cache.id()), ObjectState::Deleting);

    // Add a root referencing an unresolved object while `cache` is Deleting.
    original
        .protect(root(
            2,
            ProtectionReason::UnfinishedOperation,
            vec![missing_id],
        ))
        .unwrap();

    let (objects, roots, deleting) = original.snapshot_state();
    assert_eq!(objects.len(), 3);
    assert_eq!(roots.len(), 2);
    assert_eq!(deleting, vec![cache.id()]);

    let mut restored = Retention::restore_snapshot(
        objects.clone(),
        roots.clone(),
        deleting.clone(),
        &mut Entropy(2),
    )
    .unwrap();
    assert_eq!(restored.object_state(leaf.id()), ObjectState::Present);
    assert_eq!(restored.object_state(branch.id()), ObjectState::Present);
    assert_eq!(restored.object_state(cache.id()), ObjectState::Deleting);
    assert!(restored.is_protected(branch.id()));
    assert!(restored.is_protected(leaf.id()));
    assert!(!restored.is_protected(cache.id()));
    assert_eq!(
        restored.pending_deletions().collect::<Vec<_>>(),
        vec![cache.id()]
    );
    assert_eq!(
        restored.protection_root(RetentionRootId::from_bytes([1; 32])),
        original.protection_root(RetentionRootId::from_bytes([1; 32]))
    );
    assert_eq!(
        restored.protection_root(RetentionRootId::from_bytes([2; 32])),
        original.protection_root(RetentionRootId::from_bytes([2; 32]))
    );
    // Unresolved reference still blocks evaluation.
    assert!(matches!(
        restored.evaluate(&ids(&[&leaf])),
        Err(RetentionError::IncompleteClosure(id)) if id == missing_id
    ));
    // Resuming and finishing deletion works identically on the restored instance.
    let ticket = restored.resume_deletion(cache.id()).unwrap();
    restored.finish_deletion(ticket).unwrap();
    assert_eq!(restored.object_state(cache.id()), ObjectState::Missing);
    assert_eq!(restored.pending_deletions().len(), 0);

    // Reject restoring a protected object as deleting.
    assert_eq!(
        Retention::restore_snapshot(objects, roots, vec![leaf.id()], &mut Entropy(3)).err(),
        Some(RetentionError::StalePlan)
    );
}
