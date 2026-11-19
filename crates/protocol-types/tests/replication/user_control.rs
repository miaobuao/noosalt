use protocol_types::replication::ReplicaUserControlRequest;
use protocol_types::{ObjectId, UserControlId};

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn own_user_stream_cannot_select_a_user_or_resource() {
    use protocol_types::replication::{ReplicaBodyScope, ReplicaMetadataScope, ReplicaStreamScope};

    let bytes = [0x84, 1, 3, 0xf6, 0xf6];
    strict(&ReplicaStreamScope::UserControl, &bytes);
    assert_eq!(
        ReplicaMetadataScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ReplicaBodyScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    for index in [3, 4] {
        for replacement in [vec![0], vec![0x80], {
            let mut id = vec![0x58, 0x20];
            id.extend([0xff; 32]);
            id
        }] {
            let mut changed = bytes.to_vec();
            changed.splice(index..=index, replacement);
            assert!(ReplicaStreamScope::from_canonical_bytes(&changed).is_err());
        }
    }
    for (index, value) in [(1, 0), (1, 2), (2, 12)] {
        let mut changed = bytes;
        changed[index] = value;
        assert_eq!(
            ReplicaStreamScope::from_canonical_bytes(&changed),
            Err(DecodeError::UnsupportedProfile)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn own_user_requests_have_fixed_strict_schema_one_vectors() {
    let id = UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    for (request, expected) in [
        (ReplicaUserControlRequest::Head, vec![0x83, 1, 0, 0xf6]),
        (ReplicaUserControlRequest::Original(id), {
            let mut bytes = vec![0x83, 1, 1, 0x58, 0x20];
            bytes.extend([0xff; 32]);
            bytes
        }),
    ] {
        strict(&request, &expected);
        assert!(expected.len() <= ReplicaUserControlRequest::MAX_ENCODED_LEN);
        for version in [0, 2] {
            let mut changed = expected.clone();
            changed[1] = version;
            assert_eq!(
                ReplicaUserControlRequest::from_canonical_bytes(&changed),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        let mut changed = expected.clone();
        changed[2] = 2;
        assert_eq!(
            ReplicaUserControlRequest::from_canonical_bytes(&changed),
            Err(DecodeError::UnsupportedProfile)
        );
        let mut overlong = vec![0x83, 1, 0x18, expected[2]];
        overlong.extend_from_slice(&expected[3..]);
        assert_eq!(
            ReplicaUserControlRequest::from_canonical_bytes(&overlong),
            Err(DecodeError::NonCanonical)
        );
    }
    assert_eq!(
        ReplicaUserControlRequest::Original(id)
            .to_canonical_bytes()
            .len(),
        ReplicaUserControlRequest::MAX_ENCODED_LEN
    );
}
