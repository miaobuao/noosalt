#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use peer_fabric::{
    CanonicalSet, DropBucketRange, DropQuotaPolicy, DropTtlMs, ObjectId, ObjectScope,
};
use protocol_core::{
    ReconcileIndex, ReconcileMessageV1, RecordId, WireValue, reconcile_step,
};
use replica_kernel::{ContentHash, KeyShardInclusionProofV1, KeyShardV1};
use std::collections::BTreeSet;
use std::num::NonZeroU64;

const MAX_OFFER_IDS_PER_STEP: usize = 1_024;

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    // 1. Structure-aware Negentropy / RBSR set reconciliation convergence & offer-budget invariants.
    let mk_id_set = |u: &mut Unstructured<'_>| -> arbitrary::Result<BTreeSet<RecordId>> {
        let n = u.int_in_range(0..=96usize)?;
        let mut set = BTreeSet::new();
        for _ in 0..n {
            let prefix: u8 = u.arbitrary()?;
            let suffix: u16 = u.arbitrary()?;
            let mut b = [0u8; 32];
            b[0] = prefix;
            b[1..3].copy_from_slice(&suffix.to_be_bytes());
            set.insert(RecordId::from_bytes(b));
        }
        Ok(set)
    };
    if let (Ok(set_a), Ok(set_b)) = (mk_id_set(&mut u), mk_id_set(&mut u)) {
        let idx_a = ReconcileIndex::from_ids(set_a.iter().copied().collect());
        let idx_b = ReconcileIndex::from_ids(set_b.iter().copied().collect());
        let mut a_missing = BTreeSet::new();
        let mut b_missing = BTreeSet::new();
        let mut next_msg = Some(idx_a.initial_message());
        let mut turn_b = true;
        let mut rounds = 0usize;
        while let Some(msg) = next_msg {
            rounds += 1;
            assert!(rounds <= 64, "RBSR failed to converge within 64 rounds");
            let wire = msg.to_canonical_bytes();
            let decoded = ReconcileMessageV1::from_canonical_bytes(&wire).expect("canonical wire");
            assert_eq!(decoded, msg);
            let step = if turn_b {
                reconcile_step(&idx_b, &decoded).expect("step b")
            } else {
                reconcile_step(&idx_a, &decoded).expect("step a")
            };
            assert!(step.have_for_peer.len() <= MAX_OFFER_IDS_PER_STEP);
            if turn_b {
                b_missing.extend(step.need_from_peer);
                a_missing.extend(step.have_for_peer);
            } else {
                a_missing.extend(step.need_from_peer);
                b_missing.extend(step.have_for_peer);
            }
            next_msg = step.response;
            turn_b = !turn_b;
        }
        let expected_a_missing: BTreeSet<RecordId> = set_b.difference(&set_a).copied().collect();
        let expected_b_missing: BTreeSet<RecordId> = set_a.difference(&set_b).copied().collect();
        assert_eq!(a_missing, expected_a_missing);
        assert_eq!(b_missing, expected_b_missing);

        // Adversarial raw wire message directly against `idx_a`: zero panics, bounded offers, canonical reply.
        if let Ok(raw_msg) = ReconcileMessageV1::from_canonical_bytes(data)
            && let Ok(step) = reconcile_step(&idx_a, &raw_msg)
        {
            assert!(step.have_for_peer.len() <= MAX_OFFER_IDS_PER_STEP);
            if let Some(resp) = step.response {
                let wire = resp.to_canonical_bytes();
                assert_eq!(
                    ReconcileMessageV1::from_canonical_bytes(&wire).ok(),
                    Some(resp)
                );
            }
        }
    }

    // 2. Adversarial KeyShard / Merkle proof verification zero-panic check on arbitrary wire inputs.
    if let (Ok(shard), Ok(proof)) = (
        KeyShardV1::from_canonical_bytes(data),
        KeyShardInclusionProofV1::from_canonical_bytes(data),
    ) {
        let _ = proof.verify_shard(ContentHash::from_bytes([0u8; 32]), &shard);
    }

    // 3. Structure-aware AOI ObjectScope lattice algebra invariants.
    let mk_scope = |u: &mut Unstructured<'_>| -> arbitrary::Result<ObjectScope> {
        if u.arbitrary::<bool>()? {
            return Ok(ObjectScope::All);
        }
        let n = u.int_in_range(0..=8usize)?;
        let mut ids = Vec::with_capacity(n);
        for _ in 0..n {
            let tag: u8 = u.arbitrary()?;
            ids.push(ObjectId::from_bytes([tag; 32]));
        }
        Ok(ObjectScope::Subset(CanonicalSet::new(ids)))
    };

    if let (Ok(a), Ok(b), Ok(c)) = (mk_scope(&mut u), mk_scope(&mut u), mk_scope(&mut u)) {
        let ab = a.intersect(&b);
        assert_eq!(ab, b.intersect(&a));
        assert_eq!(a.intersect(&a), a);
        assert_eq!(ab.intersect(&c), a.intersect(&b.intersect(&c)));
        assert!(ab.is_subset_of(&a));
        assert!(ab.is_subset_of(&b));
    }

    // 2. Drop TTL clamping & elastic quota invariants under arbitrary 64-bit inputs.
    if let Ok(raw_ms) = u.arbitrary::<u64>() {
        if let Some(ttl) = DropTtlMs::clamped(raw_ms) {
            assert!(ttl.get() >= 1 && ttl.get() <= peer_fabric::MAX_DROP_TTL_MS);
        } else {
            assert_eq!(raw_ms, 0);
        }
    }
    if let (Ok(avail), Ok(max_t), Ok(max_u)) = (
        u.arbitrary::<Option<u64>>(),
        u.arbitrary::<u64>(),
        u.arbitrary::<u64>(),
    ) {
        let (t1, u1) = DropQuotaPolicy::ElasticDefault.effective_limits(avail);
        assert!(u1 <= t1);
        let (t2, u2) = DropQuotaPolicy::Explicit {
            max_total_bytes: max_t,
            max_per_uploader_bytes: max_u,
            max_envelope_bytes: 1024,
        }
        .effective_limits(avail);
        assert!(t2 <= max_t && u2 <= max_u);
    }
    if let (Ok(min_raw), Ok(lat_raw)) = (u.arbitrary::<u64>(), u.arbitrary::<u64>())
        && let (Some(mn), Some(lt)) = (NonZeroU64::new(min_raw), NonZeroU64::new(lat_raw))
    {
        assert_eq!(
            DropBucketRange::retained(mn, lt).is_some(),
            min_raw <= lat_raw
        );
    }
});
