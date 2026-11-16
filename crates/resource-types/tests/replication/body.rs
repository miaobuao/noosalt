use resource_types::cipher::{
    CipherHeaderV1, CipherKind, CipherObjectV1, CipherProfile, ObjectNonce,
};
use resource_types::codec::{DecodeError, WireValue};
use resource_types::replication::{
    ReplicaBodyRequest, ReplicaBodyResponse, ReplicaBodyScope, ReplicaBodySelection,
    ReplicaMetadataScope, ReplicaResourceScope,
};
use resource_types::*;

use super::strict;

fn bytes32(bytes: &mut Vec<u8>, value: u8) {
    bytes.extend([0x58, 0x20]);
    bytes.extend([value; 32]);
}

fn scope(selection: ReplicaBodySelection) -> ReplicaBodyScope {
    ReplicaBodyScope {
        target: ResourceRef {
            domain: AccessDomainId::from_bytes([0xa0; 32]),
            resource: ResourceId::from_bytes([0xb0; 32]),
        },
        version: FactId::from_object_id(ObjectId::from_bytes([0xc0; 32])),
        selection,
    }
}

fn scope_bytes(selection: &[u8]) -> Vec<u8> {
    // Independent hand CBOR: [1, body, [domain, resource], [version, selection]].
    let mut bytes = vec![0x84, 1, 2, 0x82];
    bytes32(&mut bytes, 0xa0);
    bytes32(&mut bytes, 0xb0);
    bytes.push(0x82);
    bytes32(&mut bytes, 0xc0);
    bytes.extend(selection);
    bytes
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_dispatch_preserves_metadata_and_binds_exact_body_selection_without_keys() {
    let max = [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    let mut largest = vec![0x83, 1];
    largest.extend(max);
    largest.extend(max);
    for (selection, encoded) in [
        (ReplicaBodySelection::Full, vec![0x81, 0]),
        (ReplicaBodySelection::Range(0..0), vec![0x83, 1, 0, 0]),
        (ReplicaBodySelection::Range(1..23), vec![0x83, 1, 1, 23]),
        (ReplicaBodySelection::Range(u64::MAX..u64::MAX), largest),
    ] {
        let scope = scope(selection);
        let bytes = scope_bytes(&encoded);
        strict(&scope, &bytes);
        strict(&ReplicaResourceScope::Body(scope.clone()), &bytes);
        assert!(bytes.len() <= ReplicaResourceScope::MAX_ENCODED_LEN);
        if encoded.len() == 20 {
            assert_eq!(bytes.len(), ReplicaResourceScope::MAX_ENCODED_LEN);
        }
        assert!(ReplicaMetadataScope::from_canonical_bytes(&bytes).is_err());
        for (offset, bad) in [(0, 0x83), (1, 0), (1, 2), (2, 3), (72, 0x81)] {
            let mut changed = bytes.clone();
            changed[offset] = bad;
            assert!(ReplicaResourceScope::from_canonical_bytes(&changed).is_err());
        }
        for offset in [1, 2] {
            let mut changed = bytes.clone();
            changed.splice(offset..offset + 1, [0x18, bytes[offset]]);
            assert_eq!(
                ReplicaResourceScope::from_canonical_bytes(&changed),
                Err(DecodeError::NonCanonical)
            );
        }
    }
    for metadata in [
        ReplicaMetadataScope::Facts {
            target: scope(ReplicaBodySelection::Full).target,
        },
        ReplicaMetadataScope::Inventory {
            target: scope(ReplicaBodySelection::Full).target,
            kind: ResourceKind::Directory,
        },
    ] {
        let bytes = metadata.to_canonical_bytes();
        strict(&ReplicaResourceScope::Metadata(metadata), &bytes);
        assert_eq!(bytes.len(), ReplicaMetadataScope::ENCODED_LEN);
        assert!(ReplicaBodyScope::from_canonical_bytes(&bytes).is_err());
    }
    assert_eq!(
        ReplicaBodyScope::from_canonical_bytes(&scope_bytes(&[0x83, 1, 2, 1])),
        Err(DecodeError::InvalidValue)
    );
    for selection in [&[0x81, 1][..], &[0x83, 0, 0, 0], &[0x83, 2, 0, 0]] {
        assert!(ReplicaBodyScope::from_canonical_bytes(&scope_bytes(selection)).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_commands_and_ciphertext_have_independent_schema_one_bytes_not_durable_receipts() {
    let command = [0x82, 1, 0];
    strict(&ReplicaBodyRequest::Next, &command);
    assert!(command.len() <= ReplicaBodyRequest::MAX_ENCODED_LEN);
    for bytes in [[0x82, 2, 0], [0x82, 1, 1], [0x82, 1, 0xf6]] {
        assert!(ReplicaBodyRequest::from_canonical_bytes(&bytes).is_err());
    }
    let object = CipherObjectV1 {
        header: CipherHeaderV1 {
            kind: CipherKind::DataChunk,
            domain_id: AccessDomainId::from_bytes([0xa0; 32]),
            cipher_profile: CipherProfile::from_canonical_bytes(&[1]).unwrap(),
            plaintext_length: 0,
            storage_children: CanonicalSet::new(vec![]),
            nonce: ObjectNonce::from_bytes([0x51; 24]),
        },
        ciphertext: vec![0x61; 16],
    };
    let mut bytes = vec![0x83, 1, 0, 0x82, 0x87, 1, 0];
    bytes32(&mut bytes, 0xa0);
    bytes.extend([1, 0, 0x80, 0x58, 0x18]);
    bytes.extend([0x51; 24]);
    bytes.push(0x50);
    bytes.extend([0x61; 16]);
    strict(&ReplicaBodyResponse::Object(Box::new(object)), &bytes);
    for (offset, bad) in [(1, 2), (2, 2), (5, 2), (42, 1)] {
        let mut changed = bytes.clone();
        changed[offset] = bad;
        assert!(ReplicaBodyResponse::from_canonical_bytes(&changed).is_err());
    }
    strict(&ReplicaBodyResponse::Complete, &[0x83, 1, 1, 0xf6]);
    for bytes in [[0x83, 1, 1, 0], [0x83, 2, 1, 0xf6], [0x83, 1, 2, 0xf6]] {
        assert!(ReplicaBodyResponse::from_canonical_bytes(&bytes).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_position_hints_preserve_next_bytes_and_bind_canonical_u64_ordinals() {
    for (ordinal, suffix) in [
        (0, vec![0]),
        (23, vec![23]),
        (24, vec![0x18, 24]),
        (256, vec![0x19, 1, 0]),
        (
            u64::MAX,
            vec![0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ] {
        let mut bytes = vec![0x83, 1, 1];
        bytes.extend(suffix);
        strict(&ReplicaBodyRequest::At { ordinal }, &bytes);
        assert!(bytes.len() <= ReplicaBodyRequest::MAX_ENCODED_LEN);
        if ordinal == u64::MAX {
            assert_eq!(bytes.len(), ReplicaBodyRequest::MAX_ENCODED_LEN);
        }
    }
    for bytes in [
        &[0x83, 1, 0, 0][..],
        &[0x83, 2, 1, 0],
        &[0x83, 1, 2, 0],
        &[0x83, 1, 1, 0x20],
        &[0x83, 1, 1, 0xf6],
        &[0x84, 1, 1, 0, 0],
    ] {
        assert!(ReplicaBodyRequest::from_canonical_bytes(bytes).is_err());
    }
    for bytes in [&[0x83, 0x18, 1, 1, 0][..], &[0x83, 1, 1, 0x18, 0]] {
        assert_eq!(
            ReplicaBodyRequest::from_canonical_bytes(bytes),
            Err(DecodeError::NonCanonical)
        );
    }
}
