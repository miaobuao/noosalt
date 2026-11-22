use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::replication::{
    ReplicaBodyScope, ReplicaCustodyScope, ReplicaDomainSealRequest, ReplicaMetadataScope,
    ReplicaResourceSealScope, ReplicaStreamScope,
};
use protocol_types::{AccessDomainId, DomainControlId, FactId, ObjectId};

use super::strict;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_seal_scope_is_strict_and_disjoint() {
    let domain = AccessDomainId::from_bytes([0xa4; 32]);
    let mut bytes = vec![0x84, 1, 8, 0x58, 0x20];
    bytes.extend([0xa4; 32]);
    bytes.push(0xf6);
    strict(&ReplicaStreamScope::DomainSeal(domain), &bytes);
    assert!(bytes.len() <= ReplicaStreamScope::MAX_ENCODED_LEN);
    assert!(ReplicaMetadataScope::from_canonical_bytes(&bytes).is_err());
    assert!(ReplicaBodyScope::from_canonical_bytes(&bytes).is_err());
    assert!(ReplicaResourceSealScope::from_canonical_bytes(&bytes).is_err());
    assert!(ReplicaCustodyScope::from_canonical_bytes(&bytes).is_err());
    for (offset, value) in [(1, 0), (1, 2), (2, 14), (37, 0)] {
        let mut invalid = bytes.clone();
        invalid[offset] = value;
        assert!(ReplicaStreamScope::from_canonical_bytes(&invalid).is_err());
    }
    bytes.splice(2..3, [0x18, 8]);
    assert_eq!(
        ReplicaStreamScope::from_canonical_bytes(&bytes),
        Err(DecodeError::NonCanonical)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_seal_requests_have_strict_bounded_vectors() {
    let control = DomainControlId::from_object_id(ObjectId::from_bytes([0x11; 32]));
    let fact = FactId::from_object_id(ObjectId::from_bytes([0x22; 32]));
    for request in [
        ReplicaDomainSealRequest::Index(control),
        ReplicaDomainSealRequest::Fact { control, fact },
    ] {
        let mut expected = vec![
            0x84,
            1,
            u8::from(matches!(request, ReplicaDomainSealRequest::Fact { .. })),
            0x58,
            0x20,
        ];
        expected.extend([0x11; 32]);
        match request {
            ReplicaDomainSealRequest::Index(_) => expected.push(0xf6),
            ReplicaDomainSealRequest::Fact { .. } => {
                expected.extend([0x58, 0x20]);
                expected.extend([0x22; 32]);
                assert_eq!(expected.len(), ReplicaDomainSealRequest::MAX_ENCODED_LEN);
            }
        }
        strict(&request, &expected);
        assert!(expected.len() <= ReplicaDomainSealRequest::MAX_ENCODED_LEN);
        for (offset, value) in [(1, 0), (1, 2), (2, 2)] {
            let mut invalid = expected.clone();
            invalid[offset] = value;
            assert_eq!(
                ReplicaDomainSealRequest::from_canonical_bytes(&invalid),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        let mut overlong = expected;
        overlong.splice(2..3, [0x18, overlong[2]]);
        assert_eq!(
            ReplicaDomainSealRequest::from_canonical_bytes(&overlong),
            Err(DecodeError::NonCanonical)
        );
    }
}
