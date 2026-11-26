#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use peer_fabric::{
    CanonicalSet, DropBucketRange, DropQuotaPolicy, DropTtlMs, ObjectId, ObjectScope,
};
use std::num::NonZeroU64;

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    // 1. Structure-aware AOI ObjectScope lattice algebra invariants.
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
