#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;

use proptest::prelude::*;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::envelope::{EnvelopeContextV1, KeyEnvelopeShardV1};
use protocol_types::replication::{
    DomainSyncFingerprint, DomainSyncIndex, DomainSyncItem, DomainSyncKey, DomainSyncRangeClaim,
    DomainSyncRangeResolution, DomainSyncRequest, DomainSyncResponse, ReplicaBodyRequest,
    ReplicaMetadataResponse,
};
use protocol_types::{AccessDomainId, EntryName, FactId, ObjectId, ResourceId, ResourceKind};

fn assert_canonical_unique<T: WireValue>(bytes: &[u8]) {
    if let Ok(value) = T::from_canonical_bytes(bytes) {
        let encoded = value.to_canonical_bytes();
        assert_eq!(
            encoded.as_slice(),
            bytes,
            "non-canonical bytes accepted by {}",
            std::any::type_name::<T>()
        );
        let redecoded =
            T::from_canonical_bytes(&encoded).expect("canonical re-decode must succeed");
        assert_eq!(redecoded.to_canonical_bytes(), encoded);
    }
}

fn key_from_pair(a: u16, b: u16) -> DomainSyncKey {
    let mut r = [0_u8; 32];
    r[0..2].copy_from_slice(&a.to_be_bytes());
    let mut f = [0_u8; 32];
    f[0..2].copy_from_slice(&b.to_be_bytes());
    DomainSyncKey {
        resource: ResourceId::from_bytes(r),
        fact: FactId::from_object_id(ObjectId::from_bytes(f)),
    }
}

fn items_from_keys(keys: &[DomainSyncKey]) -> Vec<DomainSyncItem> {
    keys.iter()
        .copied()
        .map(|key| DomainSyncItem {
            key,
            kind: ResourceKind::File,
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn proptest_wire_decoders_never_panic_and_enforce_canonical_bijection(
        raw in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        assert_canonical_unique::<CipherObjectV1>(&raw);
        assert_canonical_unique::<DomainSyncRangeResolution>(&raw);
        assert_canonical_unique::<DomainSyncRequest>(&raw);
        assert_canonical_unique::<DomainSyncResponse>(&raw);
        assert_canonical_unique::<ReplicaBodyRequest>(&raw);
        assert_canonical_unique::<ReplicaMetadataResponse>(&raw);
        assert_canonical_unique::<ControlScope>(&raw);
        assert_canonical_unique::<EnvelopeContextV1>(&raw);
        assert_canonical_unique::<KeyEnvelopeShardV1>(&raw);
        assert_canonical_unique::<EntryName>(&raw);
    }

    #[test]
    fn proptest_rbsr_random_sets_converge_to_exact_set_difference(
        local_pairs in proptest::collection::vec((0_u16..200, 0_u16..8), 0..80),
        remote_pairs in proptest::collection::vec((0_u16..200, 0_u16..8), 0..80),
    ) {
        let domain = AccessDomainId::from_bytes([0x42; 32]);
        let local_keys: Vec<DomainSyncKey> = local_pairs.into_iter().map(|(a, b)| key_from_pair(a, b)).collect();
        let remote_keys: Vec<DomainSyncKey> = remote_pairs.into_iter().map(|(a, b)| key_from_pair(a, b)).collect();
        let local_idx = DomainSyncIndex::new(domain, items_from_keys(&local_keys));
        let remote_idx = DomainSyncIndex::new(domain, items_from_keys(&remote_keys));

        let mut stack: Vec<(DomainSyncRangeClaim, u8)> = vec![(local_idx.range_claim(None, None), 0)];
        let mut missing: Vec<DomainSyncItem> = Vec::new();
        let mut seen_missing: BTreeSet<DomainSyncKey> = BTreeSet::new();
        while let Some((claim, depth)) = stack.pop() {
            prop_assert!(depth <= DomainSyncIndex::MAX_RECONCILE_DEPTH);
            let res = remote_idx.resolve_claim(&claim);
            // Wire roundtrip every resolution to also verify strict canonical codec.
            let encoded = res.to_canonical_bytes();
            let decoded = DomainSyncRangeResolution::from_canonical_bytes(&encoded)
                .expect("resolution must decode canonically");
            prop_assert_eq!(&decoded, &res);

            let mut next = Vec::new();
            local_idx
                .apply_resolution_for(&claim, &decoded, &mut next, &mut missing, &mut seen_missing)
                .expect("honest RBSR resolution must validate");
            for child in next.into_iter().rev() {
                stack.push((child, depth + 1));
            }
        }

        let mut missing_keys: Vec<DomainSyncKey> = missing.into_iter().map(|item| item.key).collect();
        missing_keys.sort();
        missing_keys.dedup();
        let mut expected: Vec<DomainSyncKey> = remote_keys
            .into_iter()
            .filter(|k| !local_keys.contains(k))
            .collect();
        expected.sort();
        expected.dedup();
        prop_assert_eq!(missing_keys, expected);
    }

    #[test]
    fn proptest_rbsr_rejects_byzantine_non_narrowing_and_overflow_splits(
        split_count in (DomainSyncRangeResolution::MAX_SPLIT_CLAIMS + 1)..=(DomainSyncRangeResolution::MAX_SPLIT_CLAIMS + 16),
    ) {
        let domain = AccessDomainId::from_bytes([0x42; 32]);
        let local = DomainSyncIndex::new(
            domain,
            items_from_keys(&[key_from_pair(1, 0), key_from_pair(100, 0)]),
        );
        let root = local.range_claim(None, None);

        // Non-narrowing split that echoes full range back must be rejected.
        let non_narrowing = DomainSyncRangeResolution::Split {
            start: root.start,
            end: root.end,
            claims: vec![DomainSyncRangeClaim {
                start: root.start,
                end: root.end,
                count: 99,
                fingerprint: DomainSyncFingerprint([0xee; 32]),
            }],
        };
        let mut missing = Vec::new();
        let mut next = Vec::new();
        let mut seen = BTreeSet::new();
        prop_assert_eq!(
            local.apply_resolution_for(&root, &non_narrowing, &mut next, &mut missing, &mut seen),
            Err(DecodeError::InvalidValue)
        );

        // Oversized split (> MAX_SPLIT_CLAIMS) must fail both wire decode and validation.
        let oversized = DomainSyncRangeResolution::Split {
            start: root.start,
            end: root.end,
            claims: (0..split_count)
                .map(|i| {
                    let s = u16::try_from(i).unwrap_or(0);
                    DomainSyncRangeClaim {
                        start: Some(key_from_pair(s, 0)),
                        end: Some(key_from_pair(s + 1, 0)),
                        count: 1,
                        fingerprint: DomainSyncFingerprint([0x11; 32]),
                    }
                })
                .collect(),
        };
        let encoded = oversized.to_canonical_bytes();
        prop_assert!(DomainSyncRangeResolution::from_canonical_bytes(&encoded).is_err());
    }
}
