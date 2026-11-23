use protocol_types::replication::{RecoveryUserControlRequest, ReplicaUserControlRequest};
use replica_kernel::identity::Identity;
use replica_kernel::replication::{RecoveryUserControlResponse, ReplicaUserControlResponse};

use super::*;

fn responses() -> [ReplicaUserControlResponse; 5] {
    let genesis = UserGenesis::from_canonical_bytes(
        &hex::decode(include_str!("../vectors/user_genesis.v1.hex").trim()).unwrap(),
    )
    .unwrap();
    let changes = DeviceChanges {
        enroll: vec![registration()],
        retire: CanonicalSet::new(vec![]),
        next_manager: None,
    };
    [
        ReplicaUserControlResponse::Head(reference().control),
        ReplicaUserControlResponse::Genesis(Box::new(genesis)),
        ReplicaUserControlResponse::Control(Box::new(ControlRecord {
            request: SignedRequest {
                body: Request {
                    scope: appointment().scope,
                    predecessor: reference().control,
                    term: u64::MAX,
                    requester: reference(),
                    nonce: IntentNonce::from_bytes([22; 32]),
                    action: changes.clone(),
                },
                signature: Ed25519Signature::from_bytes([23; 64]),
            },
            host: reference(),
            signature: Ed25519Signature::from_bytes([24; 64]),
        })),
        ReplicaUserControlResponse::Recovery(Box::new(UserRecovery {
            user: subject().user,
            parents: CanonicalSet::new(vec![reference().control]),
            selected: reference().control,
            changes,
            nonce: IntentNonce::from_bytes([25; 32]),
            signature: Ed25519Signature::from_bytes([26; 64]),
        })),
        ReplicaUserControlResponse::Unavailable,
    ]
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn responses_wrap_original_encodings_and_reject_shape_namespace_or_version_changes() {
    for (tag, value) in responses().into_iter().enumerate() {
        // The envelope framing is specified independently of its implementation;
        // original signature bytes retain their existing encoding and identity.
        let mut expected = vec![0x83, 1, u8::try_from(tag).unwrap()];
        match &value {
            ReplicaUserControlResponse::Head(id) => {
                expected.extend([0x58, 0x20]);
                expected.extend(id.object_id().as_bytes());
            }
            ReplicaUserControlResponse::Genesis(original) => {
                expected.extend(original.to_canonical_bytes());
            }
            ReplicaUserControlResponse::Control(original) => {
                expected.extend(original.to_canonical_bytes());
            }
            ReplicaUserControlResponse::Recovery(original) => {
                expected.extend(original.to_canonical_bytes());
            }
            ReplicaUserControlResponse::Unavailable => expected.push(0xf6),
        }
        assert_eq!(value.to_canonical_bytes(), expected);
        assert_eq!(
            ReplicaUserControlResponse::from_canonical_bytes(&expected),
            Ok(value)
        );
        for end in 0..expected.len() {
            assert!(ReplicaUserControlResponse::from_canonical_bytes(&expected[..end]).is_err());
        }
        for (offset, byte) in [(0, 0x84), (1, 0), (1, 2), (2, 5)] {
            let mut changed = expected.clone();
            changed[offset] = byte;
            assert!(ReplicaUserControlResponse::from_canonical_bytes(&changed).is_err());
        }
        expected.push(0);
        assert_eq!(
            ReplicaUserControlResponse::from_canonical_bytes(&expected),
            Err(DecodeError::TrailingData)
        );
    }
    let ReplicaUserControlResponse::Control(mut original) = responses()[2].clone() else {
        unreachable!()
    };
    original.request.body.scope = ControlScope::Domain(distribution().domain);
    assert_eq!(
        ReplicaUserControlResponse::from_canonical_bytes(
            &ReplicaUserControlResponse::Control(original).to_canonical_bytes()
        ),
        Err(DecodeError::InvalidValue)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn response_correlation_binds_user_and_id_without_authenticating_claims() {
    let unknown = UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    for value in responses() {
        let (user, request) = match &value {
            ReplicaUserControlResponse::Genesis(original) => (
                original.user,
                ReplicaUserControlRequest::Original(original.id()),
            ),
            ReplicaUserControlResponse::Control(original) => (
                subject().user,
                ReplicaUserControlRequest::Original(UserControlId::from_object_id(
                    original.object_id(),
                )),
            ),
            ReplicaUserControlResponse::Recovery(original) => (
                original.user,
                ReplicaUserControlRequest::Original(original.id()),
            ),
            ReplicaUserControlResponse::Head(_) | ReplicaUserControlResponse::Unavailable => {
                assert!(value.matches_request(ReplicaUserControlRequest::Head, subject().user));
                continue;
            }
        };
        assert!(value.matches_request(request, user));
        assert!(!value.matches_request(request, UserId::from_bytes([0xff; 32])));
        assert!(!value.matches_request(ReplicaUserControlRequest::Original(unknown), user));
        assert!(!value.matches_request(ReplicaUserControlRequest::Head, user));
    }
    let ReplicaUserControlResponse::Genesis(mut original) = responses()[1].clone() else {
        unreachable!()
    };
    original.signature = Ed25519Signature::from_bytes([0; 64]);
    let request = ReplicaUserControlRequest::Original(original.id());
    let response = ReplicaUserControlResponse::Genesis(original.clone());
    assert_eq!(
        ReplicaUserControlResponse::from_canonical_bytes(&response.to_canonical_bytes()),
        Ok(response.clone())
    );
    assert!(response.matches_request(request, original.user));
    assert!(Identity::initialize(&original, original.user, original.profile).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_responses_share_original_encodings_and_reject_empty_heads_or_mismatched_unavailable() {
    let second = UserControlId::from_object_id(ObjectId::from_bytes([0xfe; 32]));
    let heads = CanonicalSet::new(vec![reference().control, second]);
    let [_, genesis, control, recovery, unavailable] = responses();
    let to_recovery = |value: ReplicaUserControlResponse| match value {
        ReplicaUserControlResponse::Head(_) => unreachable!(),
        ReplicaUserControlResponse::Genesis(v) => RecoveryUserControlResponse::Genesis(v),
        ReplicaUserControlResponse::Control(v) => RecoveryUserControlResponse::Control(v),
        ReplicaUserControlResponse::Recovery(v) => RecoveryUserControlResponse::Recovery(v),
        ReplicaUserControlResponse::Unavailable => RecoveryUserControlResponse::Unavailable,
    };
    let values = [
        RecoveryUserControlResponse::Heads(heads.clone()),
        to_recovery(genesis),
        to_recovery(control),
        to_recovery(recovery),
        to_recovery(unavailable),
    ];
    for (tag, value) in values.iter().enumerate() {
        let mut expected = vec![0x83, 1, u8::try_from(tag).unwrap()];
        match value {
            RecoveryUserControlResponse::Heads(ids) => {
                expected.push(0x82);
                for id in ids.as_slice() {
                    expected.extend([0x58, 0x20]);
                    expected.extend(id.object_id().as_bytes());
                }
            }
            RecoveryUserControlResponse::Genesis(original) => {
                expected.extend(original.to_canonical_bytes());
            }
            RecoveryUserControlResponse::Control(original) => {
                expected.extend(original.to_canonical_bytes());
            }
            RecoveryUserControlResponse::Recovery(original) => {
                expected.extend(original.to_canonical_bytes());
            }
            RecoveryUserControlResponse::Unavailable => expected.push(0xf6),
        }
        assert_eq!(value.to_canonical_bytes(), expected);
        assert_eq!(
            RecoveryUserControlResponse::from_canonical_bytes(&expected),
            Ok(value.clone())
        );
        for end in 0..expected.len() {
            assert!(RecoveryUserControlResponse::from_canonical_bytes(&expected[..end]).is_err());
        }
        for (offset, byte) in [(0, 0x84), (1, 0), (1, 2), (2, 5)] {
            let mut changed = expected.clone();
            changed[offset] = byte;
            assert!(RecoveryUserControlResponse::from_canonical_bytes(&changed).is_err());
        }
        expected.push(0);
        assert_eq!(
            RecoveryUserControlResponse::from_canonical_bytes(&expected),
            Err(DecodeError::TrailingData)
        );
    }
    // Empty heads fail decoding and request correlation; Unavailable is invalid for Heads.
    assert_eq!(
        RecoveryUserControlResponse::from_canonical_bytes(&[0x83, 1, 0, 0x80]),
        Err(DecodeError::InvalidValue)
    );
    assert!(
        !RecoveryUserControlResponse::Heads(CanonicalSet::new(vec![]))
            .matches_request(RecoveryUserControlRequest::Heads, subject().user)
    );
    assert!(
        !RecoveryUserControlResponse::Unavailable
            .matches_request(RecoveryUserControlRequest::Heads, subject().user)
    );
    assert!(
        RecoveryUserControlResponse::Heads(heads.clone())
            .matches_request(RecoveryUserControlRequest::Heads, subject().user)
    );
    assert!(
        !RecoveryUserControlResponse::Heads(heads)
            .matches_request(RecoveryUserControlRequest::Original(second), subject().user)
    );
    assert!(
        RecoveryUserControlResponse::Unavailable
            .matches_request(RecoveryUserControlRequest::Original(second), subject().user)
    );
}
