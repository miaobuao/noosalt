use resource_types::codec::{DecodeError, WireValue};
use resource_types::replication::{
    ReplicaBodyScope, ReplicaDomainControlRequest, ReplicaDomainUserControlRequest,
    ReplicaMetadataScope, ReplicaStreamScope,
};
use resource_types::{AccessDomainId, DomainControlId, ObjectId, UserControlId, UserId};

use super::strict;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_control_stream_binds_strict_schema_one_domain_bytes() {
    let domain = AccessDomainId::from_bytes([0xa4; 32]);
    let mut bytes = vec![0x84, 1, 4, 0x58, 0x20];
    bytes.extend([0xa4; 32]);
    bytes.push(0xf6);
    strict(&ReplicaStreamScope::DomainControl(domain), &bytes);
    assert!(bytes.len() <= ReplicaStreamScope::MAX_ENCODED_LEN);
    assert_eq!(
        ReplicaMetadataScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ReplicaBodyScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    // Tag 4 with null domain instead of a 32-byte AccessDomainId must fail.
    assert!(ReplicaStreamScope::from_canonical_bytes(&[0x84, 1, 4, 0xf6, 0xf6]).is_err());
    // Replacing trailing null with extra value must fail.
    let mut non_null_tail = bytes.clone();
    *non_null_tail.last_mut().unwrap() = 0;
    assert!(ReplicaStreamScope::from_canonical_bytes(&non_null_tail).is_err());
    for (index, bad) in [(1, 0), (1, 2), (2, 10)] {
        let mut changed = bytes.clone();
        changed[index] = bad;
        assert_eq!(
            ReplicaStreamScope::from_canonical_bytes(&changed),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    let mut noncanonical = bytes;
    noncanonical.splice(2..3, [0x18, 4]);
    assert_eq!(
        ReplicaStreamScope::from_canonical_bytes(&noncanonical),
        Err(DecodeError::NonCanonical)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_control_requests_have_fixed_strict_schema_one_vectors() {
    let id = DomainControlId::from_object_id(ObjectId::from_bytes([0xee; 32]));
    for (request, expected) in [
        (ReplicaDomainControlRequest::Head, vec![0x83, 1, 0, 0xf6]),
        (ReplicaDomainControlRequest::Original(id), {
            let mut bytes = vec![0x83, 1, 1, 0x58, 0x20];
            bytes.extend([0xee; 32]);
            bytes
        }),
    ] {
        strict(&request, &expected);
        assert!(expected.len() <= ReplicaDomainControlRequest::MAX_ENCODED_LEN);
        for version in [0, 2] {
            let mut changed = expected.clone();
            changed[1] = version;
            assert_eq!(
                ReplicaDomainControlRequest::from_canonical_bytes(&changed),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        let mut bad_tag = expected.clone();
        bad_tag[2] = 2;
        assert_eq!(
            ReplicaDomainControlRequest::from_canonical_bytes(&bad_tag),
            Err(DecodeError::UnsupportedProfile)
        );
        let mut overlong = vec![0x83, 1, 0x18, expected[2]];
        overlong.extend_from_slice(&expected[3..]);
        assert_eq!(
            ReplicaDomainControlRequest::from_canonical_bytes(&overlong),
            Err(DecodeError::NonCanonical)
        );
    }
    assert_eq!(
        ReplicaDomainControlRequest::Original(id)
            .to_canonical_bytes()
            .len(),
        ReplicaDomainControlRequest::MAX_ENCODED_LEN
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_user_control_stream_binds_strict_schema_one_domain_and_user_bytes() {
    let domain = AccessDomainId::from_bytes([0xa4; 32]);
    let user = UserId::from_bytes([0xb7; 32]);
    let mut bytes = vec![0x84, 1, 5, 0x58, 0x20];
    bytes.extend([0xa4; 32]);
    bytes.extend([0x58, 0x20]);
    bytes.extend([0xb7; 32]);
    strict(
        &ReplicaStreamScope::DomainUserControl { domain, user },
        &bytes,
    );
    assert_eq!(bytes.len(), 71);
    assert!(bytes.len() <= ReplicaStreamScope::MAX_ENCODED_LEN);
    assert_eq!(
        ReplicaMetadataScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ReplicaBodyScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    // Tag 5 with null user or null domain must fail.
    let mut null_domain = bytes.clone();
    null_domain.splice(3..37, [0xf6]);
    assert!(ReplicaStreamScope::from_canonical_bytes(&null_domain).is_err());
    let mut null_user = bytes.clone();
    null_user.splice(37..71, [0xf6]);
    assert!(ReplicaStreamScope::from_canonical_bytes(&null_user).is_err());
    for (index, bad) in [(1, 0), (1, 2), (2, 10)] {
        let mut changed = bytes.clone();
        changed[index] = bad;
        assert_eq!(
            ReplicaStreamScope::from_canonical_bytes(&changed),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    let mut noncanonical = bytes;
    noncanonical.splice(2..3, [0x18, 5]);
    assert_eq!(
        ReplicaStreamScope::from_canonical_bytes(&noncanonical),
        Err(DecodeError::NonCanonical)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_user_control_requests_have_fixed_strict_schema_one_vectors() {
    let id = UserControlId::from_object_id(ObjectId::from_bytes([0xcc; 32]));
    for (request, expected) in [
        (
            ReplicaDomainUserControlRequest::Heads,
            vec![0x83, 1, 0, 0xf6],
        ),
        (ReplicaDomainUserControlRequest::Original(id), {
            let mut bytes = vec![0x83, 1, 1, 0x58, 0x20];
            bytes.extend([0xcc; 32]);
            bytes
        }),
    ] {
        strict(&request, &expected);
        assert!(expected.len() <= ReplicaDomainUserControlRequest::MAX_ENCODED_LEN);
        for version in [0, 2] {
            let mut changed = expected.clone();
            changed[1] = version;
            assert_eq!(
                ReplicaDomainUserControlRequest::from_canonical_bytes(&changed),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        let mut bad_tag = expected.clone();
        bad_tag[2] = 2;
        assert_eq!(
            ReplicaDomainUserControlRequest::from_canonical_bytes(&bad_tag),
            Err(DecodeError::UnsupportedProfile)
        );
        let mut overlong = vec![0x83, 1, 0x18, expected[2]];
        overlong.extend_from_slice(&expected[3..]);
        assert_eq!(
            ReplicaDomainUserControlRequest::from_canonical_bytes(&overlong),
            Err(DecodeError::NonCanonical)
        );
    }
    assert_eq!(
        ReplicaDomainUserControlRequest::Original(id)
            .to_canonical_bytes()
            .len(),
        ReplicaDomainUserControlRequest::MAX_ENCODED_LEN
    );
}
