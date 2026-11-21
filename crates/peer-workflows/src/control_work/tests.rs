use protocol_types::envelope::{KeyEnvelopeShardV1, PhaseSecretCommitment};
use protocol_types::{
    CanonicalSet, DeviceId, Ed25519Signature, FactId, ProtocolProfileId, ResourceId, UserControlId,
    UserId,
};
use replica_kernel::keys::{
    HistoryGrantPlan, HistoryKeyGrant, KeyDistribution, KeyDistributionPayload,
};
use replica_kernel::{DeviceRef, Request};

use super::*;

fn preparation() -> PreparedDomainControl {
    let intent = DomainRotationIntent {
        domain: AccessDomainId::from_bytes([1; 32]),
        base: DomainControlId::from_object_id(ObjectId::from_bytes([2; 32])),
        profile: ProtocolProfileId::from_bytes([3; 32]),
        nonce: IntentNonce::from_bytes([4; 32]),
        seal: HistorySealIndex::empty(AccessDomainId::from_bytes([1; 32])),
    };
    let user = UserId::from_bytes([6; 32]);
    let ctrl = UserControlId::from_object_id(ObjectId::from_bytes([8; 32]));
    let shard = KeyEnvelopeShardV1 {
        shard_index: 0,
        first_user: user,
        last_user: user,
        identities: BTreeMap::from([(user, ctrl)]),
        recipients: vec![],
        envelopes: vec![],
        index_envelopes: vec![],
    };
    let plan_root = shard.plan_leaf_id();
    let shards_root = shard.shard_leaf_id();
    let request = SignedRequest {
        body: Request {
            scope: ControlScope::Domain(intent.domain),
            predecessor: intent.base,
            term: u64::MAX,
            requester: DeviceRef {
                subject: Subject {
                    user,
                    device: DeviceId::from_bytes([7; 32]),
                },
                control: ctrl,
            },
            nonce: intent.nonce,
            action: DomainProposal {
                change: DomainChange::RotateSecret {
                    distribution: Box::new(KeyDistribution {
                        domain: intent.domain,
                        base: intent.base,
                        phase: u64::MAX,
                        profile: intent.profile,
                        nonce: intent.nonce,
                        member_count: 1,
                        recipient_count: 0,
                        shard_count: 1,
                        plan_root,
                        shards_root,
                        commitment: PhaseSecretCommitment::from_bytes([9; 32]),
                        payload: KeyDistributionPayload::Inline(Box::new(shard)),
                    }),
                },
                seal: intent.seal.commitment(),
            },
        },
        // Codec fixture only. Decoding never verifies a signature or plan.
        signature: Ed25519Signature::from_bytes([0; 64]),
    };
    PreparedDomainControl {
        id: OperationId::from_bytes([5; 32]),
        request,
        intent: DomainControlWorkIntent::Rotation(intent),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn strict_preparation_codec_binds_every_approved_field_without_encoding_capabilities() {
    let original = preparation();
    let encoded = original.to_canonical_bytes();
    assert_eq!(&encoded[..2], &[0x84, 1]);
    let decoded = PreparedDomainControl::from_canonical_bytes(&encoded).unwrap();
    assert_eq!(decoded, original);
    assert_eq!(decoded.status(), original.status());
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(PreparedDomainControl::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, value) in [(0, 0x83), (1, 2)] {
        let mut changed = encoded.clone();
        changed[offset] = value;
        assert!(PreparedDomainControl::from_canonical_bytes(&changed).is_err());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(PreparedDomainControl::from_canonical_bytes(&trailing).is_err());
    for field in 0..6 {
        let mut changed = preparation();
        let DomainControlWorkIntent::Rotation(intent) = &mut changed.intent else {
            unreachable!()
        };
        match field {
            0 => intent.domain = AccessDomainId::from_bytes([10; 32]),
            1 => intent.base = DomainControlId::from_object_id(ObjectId::from_bytes([10; 32])),
            2 => intent.profile = ProtocolProfileId::from_bytes([10; 32]),
            3 => intent.nonce = IntentNonce::from_bytes([10; 32]),
            4 => {
                intent.seal = HistorySealIndex::new(
                    intent.domain,
                    BTreeMap::from([(
                        ResourceId::from_bytes([10; 32]),
                        CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes(
                            [10; 32],
                        ))]),
                    )]),
                )
                .unwrap()
            }
            _ => changed.request.body.action.change = DomainChange::Seal,
        }
        if field < 5 {
            assert_ne!(changed.intent.digest(), original.intent.digest());
        }
        assert!(
            PreparedDomainControl::from_canonical_bytes(&changed.to_canonical_bytes()).is_err()
        );
    }
}

fn unhex(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&text[offset..offset + 2], 16).unwrap())
        .collect()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn history_intent_independent_vector_and_preparation_codec_bind_the_exact_original_plan() {
    let intent = HistoryKeyGrantIntent {
        plan: HistoryGrantPlan::from_canonical_bytes(&unhex(include_str!(
            "../../../replica-kernel/tests/vectors/history_grant_plan.v1.hex"
        )))
        .unwrap(),
        seal: HistorySealIndex::empty(AccessDomainId::from_bytes([2; 32])),
    };
    // Hand-encoded CBOR wrapper and independent noble-hashes digest.
    let encoded = unhex(include_str!(
        "../../tests/vectors/history_key_grant_intent.v1.hex"
    ));
    assert_eq!(intent.to_canonical_bytes(), encoded);
    assert_eq!(
        HistoryKeyGrantIntent::from_canonical_bytes(&encoded).unwrap(),
        intent
    );
    assert_eq!(
        intent.digest().as_bytes().as_slice(),
        unhex("a19d5a87f940d4463f7d00d54a57bb9cdf2722da97482201a9d5fcb367211f56")
    );
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(HistoryKeyGrantIntent::from_canonical_bytes(&encoded[..end]).is_err());
    }
    let mut original = preparation();
    original.request.body.scope = ControlScope::Domain(intent.plan.recipients.domain);
    original.request.body.predecessor = intent.plan.recipients.base;
    original.request.body.nonce = intent.plan.recipients.nonce;
    original.request.body.action.seal = intent.seal.commitment();
    original.request.body.action.change = DomainChange::GrantHistory {
        grant: Box::new(HistoryKeyGrant {
            plan: intent.plan.clone(),
            envelopes: vec![],
        }),
    };
    original.intent = DomainControlWorkIntent::HistoryGrant(Box::new(intent));
    let encoded = original.to_canonical_bytes();
    assert_eq!(
        PreparedDomainControl::from_canonical_bytes(&encoded).unwrap(),
        original
    );
    let kind_offset = 2 + 34;
    assert_eq!(&encoded[kind_offset..kind_offset + 2], &[0x82, 1]);
    for (offset, value) in [(0, 0x83), (1, 2), (kind_offset + 1, 2)] {
        let mut changed = encoded.clone();
        changed[offset] = value;
        assert!(PreparedDomainControl::from_canonical_bytes(&changed).is_err());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(PreparedDomainControl::from_canonical_bytes(&trailing).is_err());
    for field in 0..8 {
        let mut changed = original.clone();
        let DomainControlWorkIntent::HistoryGrant(intent) = &mut changed.intent else {
            unreachable!()
        };
        match field {
            0 => {
                intent.plan.policy =
                    DomainControlId::from_object_id(ObjectId::from_bytes([0x20; 32]))
            }
            1 => intent.plan.source.distribution = ObjectId::from_bytes([0x20; 32]),
            2 => intent.plan.source.commitment = PhaseSecretCommitment::from_bytes([0x20; 32]),
            3 => intent.plan.recipients.identities.clear(),
            4 => intent.plan.recipients.recipients.clear(),
            5 => intent.plan.recipients.base = intent.plan.policy,
            6 => {
                intent.seal = HistorySealIndex::new(
                    intent.plan.recipients.domain,
                    BTreeMap::from([(
                        ResourceId::from_bytes([0x20; 32]),
                        CanonicalSet::new(vec![FactId::from_object_id(ObjectId::from_bytes(
                            [0x20; 32],
                        ))]),
                    )]),
                )
                .unwrap()
            }
            _ => changed.request.body.action.change = DomainChange::Seal,
        }
        assert!(
            PreparedDomainControl::from_canonical_bytes(&changed.to_canonical_bytes()).is_err()
        );
    }
}
