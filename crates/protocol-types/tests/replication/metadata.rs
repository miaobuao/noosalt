use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::fact::SignedFactEnvelopeV1;
use protocol_types::inventory::{
    InventoryCommitment, InventoryNode, InventoryPrefix, InventoryProof,
};
use protocol_types::replication::{
    ReplicaMetadataRequest, ReplicaMetadataResponse, ReplicaMetadataScope,
};
use protocol_types::*;

use super::strict;

fn bytes32(output: &mut Vec<u8>, value: u8) {
    output.extend([0x58, 0x20]);
    output.extend([value; 32]);
}

// Independent hand CBOR; none of the payload builders use production encoders.
fn commitment() -> (InventoryCommitment, Vec<u8>) {
    let mut bytes = vec![0x83, 1, 0x85, 1];
    bytes32(&mut bytes, 0xc0);
    bytes.push(0x82);
    bytes32(&mut bytes, 0xa0);
    bytes32(&mut bytes, 0xb0);
    bytes.push(0);
    bytes32(&mut bytes, 0xd0);
    bytes32(&mut bytes, 0xe0);
    (
        InventoryCommitment::from_canonical_bytes(&bytes).unwrap(),
        bytes,
    )
}

fn prefix() -> (InventoryPrefix, Vec<u8>) {
    let mut bytes = vec![0x82, 0x19, 1, 0];
    bytes32(&mut bytes, 0x51);
    (InventoryPrefix::new([0x51; 32], 256).unwrap(), bytes)
}

fn original() -> (SignedFactEnvelopeV1, Vec<u8>) {
    let mut bytes = vec![0x82, 0x82, 0x84, 0x88, 1];
    for value in [0xa0, 0xb0, 0xc0] {
        bytes32(&mut bytes, value);
    }
    bytes.extend([0x82, 0x82]);
    for value in [1, 2, 3, 0xd0] {
        bytes32(&mut bytes, value);
    }
    bytes.extend([0x80, 0, 1, 0, 0x58, 0x18]);
    bytes.extend([4; 24]);
    bytes.push(0x50);
    bytes.extend([5; 16]);
    bytes.extend([0x58, 0x40]);
    bytes.extend([6; 64]);
    (
        SignedFactEnvelopeV1::from_canonical_bytes(&bytes).unwrap(),
        bytes,
    )
}

fn framed(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x83, 1, tag];
    bytes.extend(payload);
    bytes
}

fn strict_frame<T: WireValue + std::fmt::Debug + PartialEq>(
    value: T,
    bytes: Vec<u8>,
    last_tag: u8,
) {
    strict(&value, &bytes);
    for (offset, bad) in [(0, 0x84), (1, 0), (1, 2), (2, last_tag + 1)] {
        let mut corrupt = bytes.clone();
        corrupt[offset] = bad;
        assert_eq!(
            T::from_canonical_bytes(&corrupt),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    for offset in [1, 2] {
        let mut noncanonical = bytes.clone();
        noncanonical.splice(offset..offset + 1, [0x18, bytes[offset]]);
        assert_eq!(
            T::from_canonical_bytes(&noncanonical),
            Err(DecodeError::NonCanonical)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_commands_and_replies_have_independent_strict_schema_one_bytes() {
    strict_frame(ReplicaMetadataRequest::Commitment, framed(0, &[0xf6]), 2);
    let (prefix, prefix_bytes) = prefix();
    strict_frame(
        ReplicaMetadataRequest::Probe(prefix),
        framed(1, &prefix_bytes),
        2,
    );
    let mut id = Vec::new();
    bytes32(&mut id, 0x51);
    strict_frame(
        ReplicaMetadataRequest::Fact(FactId::from_object_id(ObjectId::from_bytes([0x51; 32]))),
        framed(2, &id),
        2,
    );
    let (commitment, bytes) = commitment();
    strict_frame(
        ReplicaMetadataResponse::Commitment(commitment),
        framed(0, &bytes),
        3,
    );
    let proof = InventoryProof {
        prefix,
        node: InventoryNode::Empty,
        siblings: vec![],
    };
    let mut proof_bytes = vec![0x84, 1];
    proof_bytes.extend(&prefix_bytes);
    proof_bytes.extend([0x81, 0, 0x80]);
    strict_frame(
        ReplicaMetadataResponse::Probe(proof),
        framed(1, &proof_bytes),
        3,
    );
    let (original, bytes) = original();
    strict_frame(
        ReplicaMetadataResponse::Fact(Box::new(original)),
        framed(2, &bytes),
        3,
    );
    strict_frame(ReplicaMetadataResponse::Unavailable, framed(3, &[0xf6]), 3);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn framing_never_repairs_payloads_or_confuses_absence_with_permission() {
    for payload in [&[0][..], &[0xf4], &[0x80]] {
        assert!(ReplicaMetadataRequest::from_canonical_bytes(&framed(0, payload)).is_err());
        assert!(ReplicaMetadataResponse::from_canonical_bytes(&framed(3, payload)).is_err());
    }
    let mut prefix = vec![0x82, 0];
    bytes32(&mut prefix, 1);
    assert_eq!(
        ReplicaMetadataRequest::from_canonical_bytes(&framed(1, &prefix)),
        Err(DecodeError::NonCanonical)
    );
    let (_, mut bytes) = original();
    bytes[4] = 2;
    assert_eq!(
        ReplicaMetadataResponse::from_canonical_bytes(&framed(2, &bytes)),
        Err(DecodeError::UnsupportedProfile)
    );
    let (_, bytes) = original();
    let response = ReplicaMetadataResponse::from_canonical_bytes(&framed(2, &bytes)).unwrap();
    let ReplicaMetadataResponse::Fact(original) = response else {
        panic!("lost ciphertext")
    };
    assert_eq!(original.signature, Ed25519Signature::from_bytes([6; 64]));
    assert_eq!(original.encrypted.ciphertext, [5; 16]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_scope_has_independent_fixed_width_schema_one_bytes() {
    let target = ResourceRef {
        domain: AccessDomainId::from_bytes([0xa0; 32]),
        resource: ResourceId::from_bytes([0xb0; 32]),
    };
    for (tag, kind, scope) in [
        (
            0,
            0,
            ReplicaMetadataScope::Inventory {
                target,
                kind: ResourceKind::File,
            },
        ),
        (
            0,
            1,
            ReplicaMetadataScope::Inventory {
                target,
                kind: ResourceKind::Directory,
            },
        ),
        (
            0,
            2,
            ReplicaMetadataScope::Inventory {
                target,
                kind: ResourceKind::AppendLog,
            },
        ),
        (1, 0xf6, ReplicaMetadataScope::Facts { target }),
    ] {
        let mut bytes = vec![0x84, 1, tag, 0x82];
        bytes32(&mut bytes, 0xa0);
        bytes32(&mut bytes, 0xb0);
        bytes.push(kind);
        strict(&scope, &bytes);
        assert_eq!(bytes.len(), ReplicaMetadataScope::ENCODED_LEN);
        assert_eq!(scope.target(), target);
        for (offset, bad) in [(0, 0x83), (1, 0), (1, 2), (2, 2), (72, 3)] {
            let mut corrupt = bytes.clone();
            corrupt[offset] = bad;
            assert!(ReplicaMetadataScope::from_canonical_bytes(&corrupt).is_err());
        }
        for offset in [1, 2] {
            let mut corrupt = bytes.clone();
            corrupt.splice(offset..offset + 1, [0x18, bytes[offset]]);
            assert_eq!(
                ReplicaMetadataScope::from_canonical_bytes(&corrupt),
                Err(DecodeError::NonCanonical)
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_command_receive_bound_covers_the_full_identifier_depth() {
    let (prefix, bytes) = prefix();
    let bytes = framed(1, &bytes);
    assert_eq!(bytes.len(), ReplicaMetadataRequest::MAX_ENCODED_LEN);
    strict(&ReplicaMetadataRequest::Probe(prefix), &bytes);
    for request in [
        ReplicaMetadataRequest::Commitment,
        ReplicaMetadataRequest::Fact(FactId::from_object_id(ObjectId::from_bytes([0xff; 32]))),
        ReplicaMetadataRequest::Probe(InventoryPrefix::root()),
    ] {
        assert!(request.to_canonical_bytes().len() < ReplicaMetadataRequest::MAX_ENCODED_LEN);
    }
}
