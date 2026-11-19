use protocol_types::{
    CanonicalSet, DeviceId, Ed25519Signature, IntentNonce, ObjectId, UserControlId, UserId,
};
use replica_kernel::{DeviceRef, Request, Subject};

use super::*;

fn result() -> ManagementResult<DeviceChanges> {
    let subject = Subject {
        user: UserId::from_bytes([1; 32]),
        device: DeviceId::from_bytes([2; 32]),
    };
    let reference = DeviceRef {
        subject,
        control: UserControlId::from_object_id(ObjectId::from_bytes([3; 32])),
    };
    // Codec data only: neither these zero signatures nor decoding grant trust.
    ManagementResult {
        record: ControlRecord {
            request: SignedRequest {
                body: Request {
                    scope: ControlScope::User(subject.user),
                    predecessor: reference.control,
                    term: u64::MAX,
                    requester: reference,
                    nonce: IntentNonce::from_bytes([4; 32]),
                    action: DeviceChanges {
                        enroll: vec![],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                },
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            host: reference,
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn management_results_are_strict_data_and_slots_bind_scope_term_and_full_predecessor() {
    let state = result();
    let encoded = state.to_canonical_bytes();
    assert_eq!(&encoded[..2], &[0x82, 1]);
    assert_eq!(
        ManagementResult::<DeviceChanges>::from_canonical_bytes(&encoded)
            .unwrap()
            .to_canonical_bytes(),
        encoded
    );
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(ManagementResult::<DeviceChanges>::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x81), (1, 2)] {
        let mut changed = encoded.clone();
        changed[offset] = byte;
        assert!(ManagementResult::<DeviceChanges>::from_canonical_bytes(&changed).is_err());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(ManagementResult::<DeviceChanges>::from_canonical_bytes(&trailing).is_err());
    let original = locator(&state.record.request);
    for mode in 0..3 {
        let mut changed = result();
        match mode {
            0 => changed.record.request.body.term -= 1,
            1 => {
                changed.record.request.body.predecessor =
                    UserControlId::from_object_id(ObjectId::from_bytes([5; 32]));
            }
            _ => {
                changed.record.request.body.scope =
                    ControlScope::Domain(protocol_types::AccessDomainId::from_bytes([1; 32]));
                assert!(
                    ManagementResult::<DeviceChanges>::from_canonical_bytes(
                        &changed.to_canonical_bytes()
                    )
                    .is_err()
                );
            }
        }
        assert_ne!(locator(&changed.record.request), original);
    }
}
