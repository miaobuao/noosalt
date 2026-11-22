use std::collections::BTreeMap;
use std::fmt::Debug;

use protocol_types::codec::{DecodeError, Encoder, WireValue};
use protocol_types::control::ControlScope;
use protocol_types::envelope::{
    DomainIndexCommitment, EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeShardV1,
    KeyEnvelopeV1, PhaseSecretCommitment, SecretPurpose,
};
use protocol_types::*;
use replica_kernel::authority::{
    DomainChange, DomainGenesis, DomainProposal, DomainRecovery, Role,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserGenesis, UserRecovery};
use replica_kernel::keys::{
    HistoryGrantPlan, HistoryKeyGrant, KeyDistribution, KeyDistributionPayload, PhaseSecretBinding,
    RecipientPlan,
};
use replica_kernel::{Appointment, ControlRecord, DeviceRef, Request, SignedRequest, Subject};

#[path = "control_codec/user_control.rs"]
mod user_control;

fn subject() -> Subject {
    Subject {
        user: UserId::from_bytes([1; 32]),
        device: DeviceId::from_bytes([2; 32]),
    }
}

fn reference() -> DeviceRef {
    DeviceRef {
        subject: subject(),
        control: UserControlId::from_object_id(ObjectId::from_bytes([3; 32])),
    }
}

fn appointment() -> Appointment {
    Appointment {
        scope: ControlScope::User(subject().user),
        term: u64::MAX,
        host: subject(),
        public_key: ManagementKeyId::from_bytes([4; 32]),
        possession: Ed25519Signature::from_bytes([5; 64]),
    }
}

fn registration() -> DeviceRegistration {
    DeviceRegistration {
        subject: subject(),
        endpoint: EndpointId::from_bytes([6; 32]),
        receiving_public_key: [7; 32],
        signature: Ed25519Signature::from_bytes([8; 64]),
    }
}

fn distribution() -> KeyDistribution {
    let recipient = EnvelopeRecipientV1 {
        user: subject().user,
        device: subject().device,
        key_id: ReceivingKeyId::from_bytes([9; 32]),
        public_key: [10; 32],
    };
    let shard = KeyEnvelopeShardV1 {
        shard_index: 0,
        first_user: subject().user,
        last_user: subject().user,
        identities: BTreeMap::from([(subject().user, reference().control)]),
        recipients: vec![recipient.clone()],
        envelopes: vec![KeyEnvelopeV1 {
            recipient: recipient.clone(),
            encapsulated_key: [15; 32],
            ciphertext: [16; 48],
        }],
        index_envelopes: vec![KeyEnvelopeV1 {
            recipient,
            encapsulated_key: [29; 32],
            ciphertext: [30; 48],
        }],
    };
    let plan_root = shard.plan_leaf_id();
    let shards_root = shard.shard_leaf_id();
    KeyDistribution {
        domain: AccessDomainId::from_bytes([11; 32]),
        base: DomainControlId::from_object_id(ObjectId::from_bytes([12; 32])),
        phase: u64::MAX,
        profile: ProtocolProfileId::from_bytes([13; 32]),
        nonce: IntentNonce::from_bytes([14; 32]),
        member_count: 1,
        recipient_count: 1,
        shard_count: 1,
        plan_root,
        shards_root,
        commitment: PhaseSecretCommitment::from_bytes([28; 32]),
        payload: KeyDistributionPayload::Inline(Box::new(shard)),
    }
}

fn genesis() -> DomainGenesis {
    DomainGenesis {
        domain: distribution().domain,
        owner: reference(),
        manager: appointment(),
        host: reference(),
        index_commitment: DomainIndexCommitment::from_bytes([31; 32]),
        visibility: protocol_types::DomainVisibility::PrivateEncrypted,
        nonce: distribution().nonce,
        signature: Ed25519Signature::from_bytes([27; 64]),
    }
}

fn record(change: DomainChange) -> ControlRecord<DomainProposal> {
    ControlRecord {
        request: SignedRequest {
            body: Request {
                scope: ControlScope::Domain(AccessDomainId::from_bytes([11; 32])),
                predecessor: DomainControlId::from_object_id(ObjectId::from_bytes([12; 32])),
                term: u64::MAX,
                requester: reference(),
                nonce: IntentNonce::from_bytes([14; 32]),
                action: DomainProposal {
                    change,
                    seal: protocol_types::seal::HistorySeal::empty(AccessDomainId::from_bytes(
                        [11; 32],
                    )),
                },
            },
            signature: Ed25519Signature::from_bytes([17; 64]),
        },
        host: reference(),
        signature: Ed25519Signature::from_bytes([18; 64]),
    }
}

fn roundtrip<T: WireValue + Debug + Eq>(value: T) {
    let mut bytes = value.to_canonical_bytes();
    assert_eq!(T::from_canonical_bytes(&bytes), Ok(value));
    assert!(T::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
    bytes.push(0);
    assert_eq!(
        T::from_canonical_bytes(&bytes),
        Err(DecodeError::TrailingData)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn history_grant_plan_context_matches_independent_cbor_and_hash_and_binds_complete_source() {
    struct Entropy;
    impl protocol_crypto::EntropySource for Entropy {
        fn fill_256_bits(
            &mut self,
            out: &mut [u8; 32],
        ) -> Result<(), protocol_crypto::EntropyUnavailable> {
            out.fill(10);
            Ok(())
        }
    }
    let receiving = protocol_crypto::HpkeReceivingKey::generate(&mut Entropy).unwrap();
    let source_context = EnvelopeContextV1 {
        profile: ProtocolProfileId::from_bytes([1; 32]),
        domain: AccessDomainId::from_bytes([2; 32]),
        phase: u64::MAX,
        plan: KeyContextId::from_bytes([3; 32]),
        purpose: SecretPurpose::DomainPhase,
    };
    let recipient = EnvelopeRecipientV1 {
        user: UserId::from_bytes([4; 32]),
        device: DeviceId::from_bytes([5; 32]),
        key_id: ReceivingKeyId::from_bytes([6; 32]),
        public_key: receiving.public_key(),
    };
    let source = PhaseSecretBinding {
        commitment: protocol_crypto::PhaseSecret::from_bytes([11; 32]).commitment(&source_context),
        context: source_context,
        distribution: ObjectId::from_bytes([12; 32]),
    };
    let plan = HistoryGrantPlan {
        recipients: RecipientPlan {
            domain: source.context.domain,
            base: DomainControlId::from_object_id(ObjectId::from_bytes([7; 32])),
            phase: u64::MAX,
            profile: source.context.profile,
            nonce: IntentNonce::from_bytes([8; 32]),
            identities: BTreeMap::from([(
                recipient.user,
                UserControlId::from_object_id(ObjectId::from_bytes([9; 32])),
            )]),
            recipients: vec![recipient],
        },
        policy: DomainControlId::from_object_id(ObjectId::from_bytes([13; 32])),
        source,
    };
    let bytes = hex::decode(include_str!("vectors/history_grant_plan.v1.hex").trim()).unwrap();
    assert_eq!(plan.to_canonical_bytes(), bytes);
    assert_eq!(
        HistoryGrantPlan::from_canonical_bytes(&bytes).unwrap(),
        plan
    );
    assert_eq!(
        hex::encode(plan.context().plan.as_bytes()),
        "69842d13cdf9662402691407f0469bf729129e8c5a6cdad0293befc2b7a271df"
    );
    assert_eq!(plan.context().purpose, SecretPurpose::DomainHistory);
    assert_ne!(plan.context().plan, plan.recipients.context().plan);
    for field in 0..6 {
        let mut changed = plan.clone();
        match field {
            0 => changed.source.distribution = ObjectId::from_bytes([0; 32]),
            1 => changed.source.commitment = PhaseSecretCommitment::from_bytes([0; 32]),
            2 => changed.policy = DomainControlId::from_object_id(ObjectId::from_bytes([0; 32])),
            3 => changed.recipients.base = changed.policy,
            4 => changed.recipients.nonce = IntentNonce::from_bytes([0; 32]),
            _ => changed.recipients.identities.clear(),
        }
        assert_ne!(changed.context().plan, plan.context().plan);
    }
    for end in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(HistoryGrantPlan::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x83), (1, 2)] {
        let mut changed = bytes.clone();
        changed[offset] = byte;
        assert!(HistoryGrantPlan::from_canonical_bytes(&changed).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(HistoryGrantPlan::from_canonical_bytes(&trailing).is_err());
    roundtrip(record(DomainChange::GrantHistory {
        grant: Box::new(HistoryKeyGrant {
            plan,
            envelopes: vec![],
        }),
    }));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn control_evidence_uses_one_exact_signed_encoding_with_full_width_terms() {
    let value = record(DomainChange::SetMember {
        user: subject().user,
        role: Some(Role::Manager {
            editors: true,
            viewers: false,
        }),
    });
    let bytes = hex::decode(include_str!("vectors/domain_control.v1.hex").trim()).unwrap();
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(
        ControlRecord::<DomainProposal>::from_canonical_bytes(&bytes),
        Ok(value.clone())
    );
    assert_eq!(value.object_id(), ObjectId::for_stored_object(&bytes));
    for end in 0..bytes.len() {
        assert!(ControlRecord::<DomainProposal>::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut body = Encoder::default();
    body.array(2);
    value.request.encode(&mut body);
    value.host.encode(&mut body);
    let mut body = body.into_bytes();
    body.push(0);
    let mut encoder = Encoder::default();
    encoder.array(2);
    encoder.bytes(&body);
    value.signature.encode(&mut encoder);
    assert_eq!(
        ControlRecord::<DomainProposal>::from_canonical_bytes(&encoder.into_bytes()),
        Err(DecodeError::TrailingData)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_genesis_pins_index_commitment_in_one_strict_independently_encoded_body() {
    let value = genesis();
    let bytes = hex::decode(include_str!("vectors/domain_genesis.v1.hex").trim()).unwrap();
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(
        DomainGenesis::from_canonical_bytes(&bytes),
        Ok(value.clone())
    );
    for end in 0..bytes.len() {
        assert!(DomainGenesis::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut decoder = protocol_types::codec::Decoder::new(&bytes);
    decoder.array(2).unwrap();
    let mut body = decoder.bytes().unwrap().to_vec();
    assert_eq!(body[0], 0x87);
    body[0] = 0x86;
    let mut old = Encoder::default();
    old.array(2);
    old.bytes(&body);
    value.signature.encode(&mut old);
    assert!(DomainGenesis::from_canonical_bytes(&old.into_bytes()).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn user_genesis_authenticates_its_independent_recovery_key_without_accepting_the_old_shape() {
    use identity_root::RecoveryPhrase;
    use protocol_crypto::{
        CryptoError, DeviceSigner, DeviceSigningKey, HpkeReceivingKey, ManagementSigningKey,
    };
    use replica_kernel::RuleError;
    use replica_kernel::identity::Identity;

    struct FixedEntropy(u8);
    impl protocol_crypto::EntropySource for FixedEntropy {
        fn fill_256_bits(
            &mut self,
            output: &mut [u8; 32],
        ) -> Result<(), protocol_crypto::EntropyUnavailable> {
            output.fill(self.0);
            Ok(())
        }
    }
    let root =
        RecoveryPhrase::import(&[["abandon"; 23].join(" "), "art".into()].join(" "), "").unwrap();
    let signing = DeviceSigningKey::generate(&mut FixedEntropy(0x55)).unwrap();
    let management =
        ManagementSigningKey::generate(ControlScope::User(root.user_id()), &mut FixedEntropy(0x56))
            .unwrap();
    let receiving = HpkeReceivingKey::generate(&mut FixedEntropy(0x57)).unwrap();
    let subject = Subject {
        user: root.user_id(),
        device: signing.device_id(),
    };
    let value = UserGenesis::sign(
        IdentityProfileId::from_bytes([0x19; 32]),
        DeviceRegistration::sign(
            subject.user,
            EndpointId::from_bytes([6; 32]),
            receiving.public_key(),
            &signing,
        )
        .unwrap(),
        Appointment::new(0, subject, &management).unwrap(),
        root.recovery_public_key(),
        &root,
    )
    .unwrap();
    // Independent CBOR and Node Ed25519 signatures, including both nested proofs.
    let bytes = hex::decode(include_str!("vectors/user_genesis.v1.hex").trim()).unwrap();
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(UserGenesis::from_canonical_bytes(&bytes), Ok(value.clone()));
    assert_eq!(
        hex::encode(value.id().object_id().as_bytes()),
        "e88671aa57c064d49dea9610e80c535e791d21759eba1d0b6ab93f219dce8f29"
    );
    let identity = Identity::initialize(&value, value.user, value.profile).unwrap();
    assert_eq!(identity.recovery_public_key(), root.recovery_public_key());
    for end in 0..bytes.len() {
        assert!(UserGenesis::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut changed = value.clone();
    let mut public = *value.recovery_public_key.as_bytes();
    public[0] ^= 1;
    changed.recovery_public_key = protocol_types::recovery::RecoveryPublicKey::from_bytes(public);
    assert!(matches!(
        Identity::initialize(&changed, value.user, value.profile),
        Err(RuleError::Crypto(CryptoError::InvalidSignature))
    ));
    let mut old = Encoder::default();
    old.array(5);
    old.unsigned(1);
    value.user.encode(&mut old);
    value.profile.encode(&mut old);
    value.device.encode(&mut old);
    value.manager.encode(&mut old);
    let mut encoded = Encoder::default();
    encoded.array(2);
    encoded.bytes(&old.into_bytes());
    value.signature.encode(&mut encoded);
    assert!(UserGenesis::from_canonical_bytes(&encoded.into_bytes()).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_control_variant_roundtrips_without_normalizing_signed_fields() {
    let mut legacy = distribution().to_canonical_bytes();
    assert_eq!(legacy[0], 0x8d);
    for old_shape in [0x82, 0x83, 0x84] {
        legacy[0] = old_shape;
        assert!(KeyDistribution::from_canonical_bytes(&legacy).is_err());
    }
    for role in [
        Role::Owner,
        Role::Manager {
            editors: false,
            viewers: true,
        },
        Role::Editor,
        Role::Viewer,
    ] {
        roundtrip(role);
    }
    for change in [
        DomainChange::Seal,
        DomainChange::SetMember {
            user: subject().user,
            role: None,
        },
        DomainChange::Handoff {
            manager: appointment(),
            host: reference(),
        },
        DomainChange::TransferOwnership {
            to: subject().user,
            manager: appointment(),
            host: reference(),
        },
        DomainChange::RotateSecret {
            distribution: Box::new(distribution()),
        },
        DomainChange::RevokeGrant {
            grant_id: InvitationId::from_bytes([29; 32]),
        },
        DomainChange::SetGroupMember {
            group: protocol_types::GroupId::from_bytes([30; 32]),
            user: subject().user,
            active: true,
        },
        DomainChange::RevokeWriteGrant {
            grant: InvitationId::from_bytes([31; 32]),
        },
        DomainChange::RotateSecret {
            distribution: Box::new({
                let zero = ObjectId::from_bytes([0; 32]);
                let context = KeyDistribution::context_for_parts(
                    distribution().domain,
                    distribution().base,
                    distribution().phase,
                    distribution().profile,
                    distribution().nonce,
                    0,
                    0,
                    0,
                    zero,
                );
                let phase_secret = protocol_crypto::PhaseSecret::from_bytes([0x41; 32]);
                KeyDistribution {
                    domain: distribution().domain,
                    base: distribution().base,
                    phase: distribution().phase,
                    profile: distribution().profile,
                    nonce: distribution().nonce,
                    member_count: 0,
                    recipient_count: 0,
                    shard_count: 0,
                    plan_root: zero,
                    shards_root: zero,
                    commitment: phase_secret.commitment(&context),
                    payload: KeyDistributionPayload::PublicRead(Box::new(
                        replica_kernel::PublicReadKeyMaterial {
                            phase_secret: [0x41; 32],
                            index_key: [0x42; 32],
                        },
                    )),
                }
            }),
        },
    ] {
        roundtrip(record(change));
    }
    roundtrip(UserGenesis {
        user: subject().user,
        profile: IdentityProfileId::from_bytes([19; 32]),
        recovery_public_key: protocol_types::recovery::RecoveryPublicKey::from_bytes([32; 32]),
        device: registration(),
        manager: appointment(),
        signature: Ed25519Signature::from_bytes([20; 64]),
    });
    let changes = DeviceChanges {
        enroll: vec![registration()],
        retire: CanonicalSet::new(vec![DeviceId::from_bytes([21; 32])]),
        next_manager: Some(appointment()),
    };
    let request = Request {
        scope: appointment().scope,
        predecessor: reference().control,
        term: u64::MAX,
        requester: reference(),
        nonce: IntentNonce::from_bytes([22; 32]),
        action: changes.clone(),
    };
    roundtrip(ControlRecord {
        request: SignedRequest {
            body: request,
            signature: Ed25519Signature::from_bytes([23; 64]),
        },
        host: reference(),
        signature: Ed25519Signature::from_bytes([24; 64]),
    });
    roundtrip(UserRecovery {
        user: subject().user,
        parents: CanonicalSet::new(vec![reference().control]),
        selected: reference().control,
        changes,
        nonce: IntentNonce::from_bytes([25; 32]),
        signature: Ed25519Signature::from_bytes([26; 64]),
    });
    roundtrip(genesis());
    let mut public_genesis = genesis();
    public_genesis.visibility = protocol_types::DomainVisibility::PublicRead;
    roundtrip(public_genesis);
    // Non-canonical len=8 DomainGenesis carrying PrivateEncrypted must be rejected.
    {
        let g = genesis();
        let mut inner = Encoder::default();
        inner.array(8);
        protocol_types::codec::SchemaVersion.encode(&mut inner);
        g.domain.encode(&mut inner);
        g.owner.encode(&mut inner);
        g.manager.encode(&mut inner);
        g.host.encode(&mut inner);
        g.index_commitment.encode(&mut inner);
        g.nonce.encode(&mut inner);
        protocol_types::DomainVisibility::PrivateEncrypted.encode(&mut inner);
        let mut outer = Encoder::default();
        outer.array(2);
        outer.bytes(&inner.into_bytes());
        g.signature.encode(&mut outer);
        assert_eq!(
            DomainGenesis::from_canonical_bytes(&outer.into_bytes()),
            Err(DecodeError::NonCanonical)
        );
    }
    roundtrip(DomainRecovery {
        domain: distribution().domain,
        owner: subject().user,
        parents: CanonicalSet::new(vec![distribution().base]),
        selected: distribution().base,
        manager: appointment(),
        host: reference(),
        nonce: distribution().nonce,
        signature: Ed25519Signature::from_bytes([28; 64]),
    });
    roundtrip(replica_kernel::GrantAction::WriteResource {
        domain: distribution().domain,
        domain_genesis: distribution().base,
        resource: ResourceId::from_bytes([35; 32]),
        grantee: subject().user,
    });
    let invalid = DeviceChanges {
        enroll: vec![registration(), registration()],
        retire: CanonicalSet::new(vec![]),
        next_manager: None,
    }
    .to_canonical_bytes();
    assert_eq!(
        DeviceChanges::from_canonical_bytes(&invalid),
        Err(DecodeError::NonCanonical)
    );
    let mut plan = RecipientPlan {
        domain: distribution().domain,
        base: distribution().base,
        phase: distribution().phase,
        profile: distribution().profile,
        nonce: distribution().nonce,
        identities: BTreeMap::from([(subject().user, reference().control)]),
        recipients: distribution().inline_shard().unwrap().recipients.clone(),
    };
    plan.recipients.push(plan.recipients[0].clone());
    assert_eq!(
        RecipientPlan::from_canonical_bytes(&plan.to_canonical_bytes()),
        Err(DecodeError::NonCanonical)
    );
    for bytes in [&[0x81, 4][..], &[0x82, 0, 0][..]] {
        assert_eq!(
            Role::from_canonical_bytes(bytes),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    let mut bytes = appointment().to_canonical_bytes();
    // The nested version starts immediately after the short byte-string head.
    let version = bytes.iter().position(|byte| *byte == 0x85).unwrap() + 1;
    bytes[version] = 2;
    assert_eq!(
        Appointment::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
}
