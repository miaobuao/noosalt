#![no_main]

use libfuzzer_sys::fuzz_target;
use protocol_types::codec::WireValue;
use protocol_types::replication::{
    DomainSyncIndex, DomainSyncKey, DomainSyncRangeClaim, DomainSyncRangeResolution,
};
use protocol_types::{FactId, ObjectId, ResourceId};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let key_count = usize::from(data[0] % 16);
    let mut keys = Vec::with_capacity(key_count);
    let mut cursor = 1;
    for _ in 0..key_count {
        if cursor + 64 > data.len() {
            break;
        }
        let mut r = [0_u8; 32];
        let mut f = [0_u8; 32];
        r.copy_from_slice(&data[cursor..cursor + 32]);
        f.copy_from_slice(&data[cursor + 32..cursor + 64]);
        cursor += 64;
        keys.push(DomainSyncKey {
            resource: ResourceId::from_bytes(r),
            fact: FactId::from_object_id(ObjectId::from_bytes(f)),
        });
    }
    let index = DomainSyncIndex::from_keys(keys);
    let root = index.root_claim();

    if let Ok(res) = DomainSyncRangeResolution::from_canonical_bytes(&data[cursor..]) {
        let mut missing = Vec::new();
        let mut next: Vec<DomainSyncRangeClaim> = Vec::new();
        if index
            .apply_resolution_for(&root, &res, &mut missing, &mut next)
            .is_ok()
        {
            assert!(next.len() <= DomainSyncRangeResolution::MAX_SPLIT_CLAIMS);
            for sub in &next {
                assert!(sub.start >= root.start);
                assert!(sub.end <= root.end);
            }
        }
    }
});
