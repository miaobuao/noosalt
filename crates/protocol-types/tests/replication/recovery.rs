use protocol_types::replication::{
    RecoveryHelloV1, RecoveryPublishResponse, RecoverySessionChallenge, RecoverySessionProof,
    RecoveryStreamScope, RecoveryUserControlRequest,
};
use protocol_types::{ObjectId, UserControlId};

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_claims_have_independent_strict_schema_one_vectors() {
    for (role, tag) in [(SessionRole::Initiator, 0), (SessionRole::Responder, 1)] {
        let challenge = RecoverySessionChallenge {
            profile: ProtocolProfileId::from_bytes([0x10; 32]),
            user: UserId::from_bytes([0x20; 32]),
            verifier: EndpointId::from_bytes([0x30; 32]),
            prover: EndpointId::from_bytes([0x40; 32]),
            verifier_role: role,
            challenge: [0x50; 32],
        };
        // Independent CBOR: [1, profile, user, verifier, prover, role, nonce].
        let mut body = vec![0x87, 1];
        for value in [0x10, 0x20, 0x30, 0x40] {
            body.extend([0x58, 0x20]);
            body.extend([value; 32]);
        }
        body.extend([tag, 0x58, 0x20]);
        body.extend([0x50; 32]);
        strict(&challenge, &body);
        let proof = RecoverySessionProof {
            challenge,
            signature: Ed25519Signature::from_bytes([0x60; 64]),
        };
        assert_eq!(proof.body_bytes(), body);
        let mut encoded = vec![0x82, 0x58, 173];
        assert_eq!(body.len(), 173);
        encoded.extend(&body);
        encoded.extend([0x58, 0x40]);
        encoded.extend([0x60; 64]);
        strict(&proof, &encoded);
        for version in [0, 2] {
            let mut changed = body.clone();
            changed[1] = version;
            assert_eq!(
                RecoverySessionChallenge::from_canonical_bytes(&changed),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        let mut overlong = body.clone();
        overlong.splice(1..2, [0x18, 1]);
        assert_eq!(
            RecoverySessionChallenge::from_canonical_bytes(&overlong),
            Err(DecodeError::NonCanonical)
        );
        let mut bad_role = body;
        bad_role[138] = 2;
        assert_eq!(
            RecoverySessionChallenge::from_canonical_bytes(&bad_role),
            Err(DecodeError::UnsupportedProfile)
        );
        // Embedded bodies cannot hide trailing bytes inside the outer proof.
        encoded[2] += 1;
        encoded.insert(3 + 173, 0);
        assert_eq!(
            RecoverySessionProof::from_canonical_bytes(&encoded),
            Err(DecodeError::TrailingData)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_user_control_requests_have_fixed_strict_schema_one_vectors() {
    assert_eq!(
        RecoverySessionChallenge {
            profile: ProtocolProfileId::from_bytes([1; 32]),
            user: UserId::from_bytes([2; 32]),
            verifier: EndpointId::from_bytes([3; 32]),
            prover: EndpointId::from_bytes([4; 32]),
            verifier_role: SessionRole::Initiator,
            challenge: [5; 32],
        }
        .to_canonical_bytes()
        .len(),
        RecoverySessionChallenge::ENCODED_LEN
    );
    assert_eq!(
        RecoverySessionProof {
            challenge: RecoverySessionChallenge {
                profile: ProtocolProfileId::from_bytes([1; 32]),
                user: UserId::from_bytes([2; 32]),
                verifier: EndpointId::from_bytes([3; 32]),
                prover: EndpointId::from_bytes([4; 32]),
                verifier_role: SessionRole::Responder,
                challenge: [5; 32],
            },
            signature: Ed25519Signature::from_bytes([6; 64]),
        }
        .to_canonical_bytes()
        .len(),
        RecoverySessionProof::ENCODED_LEN
    );

    let heads_bytes = [0x83, 1, 0, 0xf6];
    strict(&RecoveryUserControlRequest::Heads, &heads_bytes);

    let id = UserControlId::from_object_id(ObjectId::from_bytes([0xab; 32]));
    let mut original_bytes = vec![0x83, 1, 1, 0x58, 0x20];
    original_bytes.extend([0xab; 32]);
    assert_eq!(
        original_bytes.len(),
        RecoveryUserControlRequest::MAX_ENCODED_LEN
    );
    strict(&RecoveryUserControlRequest::Original(id), &original_bytes);

    for (offset, byte) in [(0, 0x84), (1, 0), (1, 2), (2, 2), (3, 0)] {
        let mut bad = heads_bytes.to_vec();
        bad[offset] = byte;
        assert!(RecoveryUserControlRequest::from_canonical_bytes(&bad).is_err());
    }
    let mut overlong = heads_bytes.to_vec();
    overlong.splice(1..2, [0x18, 1]);
    assert_eq!(
        RecoveryUserControlRequest::from_canonical_bytes(&overlong),
        Err(DecodeError::NonCanonical)
    );
    let mut trailing = original_bytes;
    trailing.push(0);
    assert_eq!(
        RecoveryUserControlRequest::from_canonical_bytes(&trailing),
        Err(DecodeError::TrailingData)
    );

    let scope_bytes = [0x84, 1, 0, 0xf6, 0xf6];
    assert_eq!(scope_bytes.len(), RecoveryStreamScope::MAX_ENCODED_LEN);
    strict(&RecoveryStreamScope::UserControl, &scope_bytes);
    let custody_scope_bytes = [0x84, 1, 1, 0xf6, 0xf6];
    strict(&RecoveryStreamScope::Custody, &custody_scope_bytes);
    let publish_scope_bytes = [0x84, 1, 2, 0xf6, 0xf6];
    strict(
        &RecoveryStreamScope::PublishUserRecovery,
        &publish_scope_bytes,
    );
    for (offset, byte) in [(0, 0x83), (1, 0), (1, 2), (2, 3), (3, 0), (4, 0)] {
        let mut bad = scope_bytes;
        bad[offset] = byte;
        assert!(RecoveryStreamScope::from_canonical_bytes(&bad).is_err());
    }
    let mut scope_trailing = scope_bytes.to_vec();
    scope_trailing.push(0);
    assert_eq!(
        RecoveryStreamScope::from_canonical_bytes(&scope_trailing),
        Err(DecodeError::TrailingData)
    );

    let hello = RecoveryHelloV1 {
        user: UserId::from_bytes([0xcd; 32]),
    };
    let mut hello_bytes = vec![0x82, 1, 0x58, 0x20];
    hello_bytes.extend([0xcd; 32]);
    assert_eq!(hello_bytes.len(), RecoveryHelloV1::ENCODED_LEN);
    strict(&hello, &hello_bytes);
    for (offset, byte) in [(0, 0x83), (1, 0), (1, 2), (2, 0x58), (3, 0x1f)] {
        if offset == 2 && byte == 0x58 {
            continue;
        }
        let mut bad = hello_bytes.clone();
        bad[offset] = byte;
        assert!(RecoveryHelloV1::from_canonical_bytes(&bad).is_err());
    }
    let mut hello_trailing = hello_bytes;
    hello_trailing.push(0);
    assert_eq!(
        RecoveryHelloV1::from_canonical_bytes(&hello_trailing),
        Err(DecodeError::TrailingData)
    );

    let accepted = [0x82, 1, 0];
    let rejected = [0x82, 1, 1];
    assert_eq!(accepted.len(), RecoveryPublishResponse::MAX_ENCODED_LEN);
    strict(&RecoveryPublishResponse::Accepted, &accepted);
    strict(&RecoveryPublishResponse::Rejected, &rejected);
    for (offset, byte) in [(0, 0x83), (1, 0), (1, 2), (2, 2)] {
        let mut bad = accepted;
        bad[offset] = byte;
        assert!(RecoveryPublishResponse::from_canonical_bytes(&bad).is_err());
    }
}
