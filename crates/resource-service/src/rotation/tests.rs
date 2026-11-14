use resource_core::keys::{KeyDistribution, RecipientPlan};
use resource_core::{DeviceRef, Request};
use resource_types::envelope::PhaseSecretCommitment;
use resource_types::{DeviceId, Ed25519Signature, UserControlId, UserId};

use super::*;

fn preparation() -> PreparedDomainRotation {
    let intent = DomainRotationIntent {
        domain: AccessDomainId::from_bytes([1; 32]),
        base: DomainControlId::from_object_id(ObjectId::from_bytes([2; 32])),
        profile: ProtocolProfileId::from_bytes([3; 32]),
        nonce: IntentNonce::from_bytes([4; 32]),
        seal: CanonicalSet::new(vec![]),
    };
    let plan = RecipientPlan {
        domain: intent.domain,
        base: intent.base,
        phase: u64::MAX,
        profile: intent.profile,
        nonce: intent.nonce,
        identities: BTreeMap::new(),
        recipients: vec![],
    };
    PreparedDomainRotation {
        id: OperationId::from_bytes([5; 32]),
        request: SignedRequest {
            body: Request {
                scope: ControlScope::Domain(intent.domain),
                predecessor: intent.base,
                term: u64::MAX,
                requester: DeviceRef {
                    subject: Subject {
                        user: UserId::from_bytes([6; 32]),
                        device: DeviceId::from_bytes([7; 32]),
                    },
                    control: UserControlId::from_object_id(ObjectId::from_bytes([8; 32])),
                },
                nonce: intent.nonce,
                action: DomainProposal {
                    change: DomainChange::RotateSecret {
                        distribution: Box::new(KeyDistribution {
                            plan,
                            commitment: PhaseSecretCommitment::from_bytes([9; 32]),
                            envelopes: vec![],
                            index_envelopes: vec![],
                        }),
                    },
                    seal: intent.seal.clone(),
                },
            },
            // Codec fixture only. Decoding never verifies a signature or plan.
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        intent,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn strict_preparation_codec_binds_every_approved_field_without_encoding_capabilities() {
    let original = preparation();
    let encoded = original.to_canonical_bytes();
    assert_eq!(&encoded[..2], &[0x84, 1]);
    let decoded = PreparedDomainRotation::from_canonical_bytes(&encoded).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.status(), original.status());
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(PreparedDomainRotation::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, value) in [(0, 0x83), (1, 2)] {
        let mut changed = encoded.clone();
        changed[offset] = value;
        assert!(PreparedDomainRotation::from_canonical_bytes(&changed).is_err());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(PreparedDomainRotation::from_canonical_bytes(&trailing).is_err());
    for field in 0..6 {
        let mut changed = preparation();
        match field {
            0 => changed.intent.domain = AccessDomainId::from_bytes([10; 32]),
            1 => {
                changed.intent.base =
                    DomainControlId::from_object_id(ObjectId::from_bytes([10; 32]))
            }
            2 => changed.intent.profile = ProtocolProfileId::from_bytes([10; 32]),
            3 => changed.intent.nonce = IntentNonce::from_bytes([10; 32]),
            4 => {
                changed.intent.seal =
                    CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes([10; 32]))])
            }
            _ => changed.request.body.action.change = DomainChange::Seal,
        }
        if field < 5 {
            assert_ne!(changed.intent.digest(), original.intent.digest());
        }
        assert!(
            PreparedDomainRotation::from_canonical_bytes(&changed.to_canonical_bytes()).is_err()
        );
    }
}
