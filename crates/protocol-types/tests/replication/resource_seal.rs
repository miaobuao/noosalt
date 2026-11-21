use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::replication::{
    ReplicaBodyScope, ReplicaMetadataScope, ReplicaResourceSealScope, ReplicaStreamScope,
};
use protocol_types::{AccessDomainId, DomainControlId, ObjectId, ResourceId, ResourceRef};

use super::strict;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_seal_query_has_one_exact_schema_one_resource_and_control_encoding() {
    let scope = ReplicaResourceSealScope {
        target: ResourceRef {
            domain: AccessDomainId::from_bytes([0xa4; 32]),
            resource: ResourceId::from_bytes([0xb5; 32]),
        },
        control: DomainControlId::from_object_id(ObjectId::from_bytes([0xc6; 32])),
    };
    let mut bytes = vec![0x84, 1, 6, 0x82];
    for value in [0xa4, 0xb5, 0xc6] {
        bytes.extend([0x58, 0x20]);
        bytes.extend([value; 32]);
    }
    strict(&scope, &bytes);
    strict(&ReplicaStreamScope::ResourceSeal(scope), &bytes);
    assert_eq!(bytes.len(), 106);
    assert!(bytes.len() <= ReplicaStreamScope::MAX_ENCODED_LEN);
    assert_eq!(
        ReplicaMetadataScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ReplicaBodyScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ReplicaResourceSealScope::from_canonical_bytes(
            &ReplicaStreamScope::UserControl.to_canonical_bytes()
        ),
        Err(DecodeError::UnsupportedProfile)
    );
    for (index, value) in [(1, 0), (1, 2), (2, 13)] {
        let mut changed = bytes.clone();
        changed[index] = value;
        assert_eq!(
            ReplicaResourceSealScope::from_canonical_bytes(&changed),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    for index in [1, 2] {
        let mut changed = bytes.clone();
        changed.splice(index..index + 1, [0x18, bytes[index]]);
        assert_eq!(
            ReplicaResourceSealScope::from_canonical_bytes(&changed),
            Err(DecodeError::NonCanonical)
        );
    }
}
