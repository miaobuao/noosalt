use resource_crypto::*;
use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::envelope::*;
use resource_types::local::*;
use resource_types::*;

use super::support::{FailingEntropy, TestEntropy};

fn binding() -> LocalRecordBinding {
    LocalRecordBinding {
        store: LocalStoreId::from_bytes([0x41; 32]),
        record: LocalRecordId::from_bytes([0x44; 32]),
        revision: RecordRevision::FIRST,
        purpose: LocalRecordPurpose::SoftwarePrivateKey,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_signer_matches_independent_node_ed25519_and_libsodium_encrypted_vector() {
    let key = DeviceSigningKey::generate(&mut TestEntropy(0x11)).unwrap();
    assert_eq!(
        hex::encode(key.device_id().as_bytes()),
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
    );
    let wrapping = LocalStoreKey::from_bytes([0x42; 32]);
    let record = key
        .seal_local(&wrapping, binding(), &mut TestEntropy(0x70))
        .unwrap();
    assert_eq!(
        record.to_canonical_bytes(),
        hex::decode(include_str!("../vectors/device_private_key.v1.hex").trim()).unwrap()
    );
    let restored =
        DeviceSigningKey::open_local(&wrapping, binding(), key.local_key_id(), &record).unwrap();
    for purpose in [
        DeviceSigningPurpose::LocalAuthentication,
        DeviceSigningPurpose::SessionAuthentication,
        DeviceSigningPurpose::Registration,
        DeviceSigningPurpose::UserRequest,
        DeviceSigningPurpose::DomainRequest,
        DeviceSigningPurpose::ContentFact,
        DeviceSigningPurpose::CustodyReceipt,
    ] {
        assert_eq!(
            restored.sign_device(purpose, b"fixed\0body"),
            key.sign_device(purpose, b"fixed\0body")
        );
    }
    for changed in 0..5 {
        let mut binding = binding();
        match changed {
            0 => binding.store = LocalStoreId::from_bytes([0xff; 32]),
            1 => binding.record = LocalRecordId::from_bytes([0xff; 32]),
            2 => binding.revision = RecordRevision::from_u64(2).unwrap(),
            3 => binding.purpose = LocalRecordPurpose::DomainPhaseSecret,
            _ => binding.purpose = LocalRecordPurpose::DomainIndexKey,
        }
        assert!(
            DeviceSigningKey::open_local(&wrapping, binding, key.local_key_id(), &record).is_err()
        );
    }
    let mut changed = record.clone();
    changed.ciphertext[0] ^= 1;
    assert!(
        DeviceSigningKey::open_local(&wrapping, binding(), key.local_key_id(), &changed).is_err()
    );
    assert!(
        DeviceSigningKey::open_local(
            &LocalStoreKey::from_bytes([0; 32]),
            binding(),
            key.local_key_id(),
            &record
        )
        .is_err()
    );
    assert!(
        DeviceSigningKey::open_local(
            &wrapping,
            binding(),
            LocalPrivateKeyId::DeviceSigning(DeviceId::from_bytes([0; 32])),
            &record
        )
        .is_err()
    );
    assert!(
        HpkeReceivingKey::open_local(&wrapping, binding(), key.local_key_id(), &record).is_err()
    );
    assert_eq!(
        key.seal_local(&wrapping, binding(), &mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn restored_receiving_and_management_keys_keep_exact_public_identity_and_purpose() {
    let wrapping = LocalStoreKey::from_bytes([0x42; 32]);
    let receiving = HpkeReceivingKey::generate(&mut TestEntropy(0x20)).unwrap();
    let record = receiving
        .seal_local(&wrapping, binding(), &mut TestEntropy(0x70))
        .unwrap();
    let restored =
        HpkeReceivingKey::open_local(&wrapping, binding(), receiving.local_key_id(), &record)
            .unwrap();
    let context = EnvelopeContextV1 {
        profile: ProtocolProfileId::from_bytes([1; 32]),
        domain: AccessDomainId::from_bytes([2; 32]),
        phase: 0,
        plan: KeyContextId::from_bytes([3; 32]),
        purpose: SecretPurpose::DomainPhase,
    };
    let recipient = EnvelopeRecipientV1 {
        user: UserId::from_bytes([4; 32]),
        device: DeviceId::from_bytes([5; 32]),
        key_id: ReceivingKeyId::from_bytes([6; 32]),
        public_key: restored.public_key(),
    };
    let secret = PhaseSecret::from_bytes([7; 32]);
    let envelope =
        seal_key_envelope(&context, &recipient, &secret, &mut TestEntropy(0x40)).unwrap();
    assert!(
        open_key_envelope(&context, &recipient, &restored, &envelope)
            .unwrap()
            .same_secret(&secret)
    );
    let manager =
        ManagementSigningKey::generate(ControlScope::User(recipient.user), &mut TestEntropy(0x21))
            .unwrap();
    let record = manager
        .seal_local(&wrapping, binding(), &mut TestEntropy(0x71))
        .unwrap();
    let restored =
        ManagementSigningKey::open_local(&wrapping, binding(), manager.local_key_id(), &record)
            .unwrap();
    assert_eq!(
        restored.sign_control(b"fixed"),
        manager.sign_control(b"fixed")
    );
    assert_eq!(
        restored.prove_possession(b"appointment"),
        manager.prove_possession(b"appointment")
    );
    assert!(
        ManagementSigningKey::open_local(
            &wrapping,
            binding(),
            LocalPrivateKeyId::Management {
                scope: ControlScope::Domain(context.domain),
                key: manager.public_key()
            },
            &record
        )
        .is_err()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authentic_but_mismatched_noncanonical_or_malformed_private_material_is_not_repaired() {
    let key = DeviceSigningKey::generate(&mut TestEntropy(0x11)).unwrap();
    let receiving = HpkeReceivingKey::generate(&mut TestEntropy(0x20)).unwrap();
    let wrapping = LocalStoreKey::from_bytes([0x42; 32]);
    for mode in 0..8 {
        let mut encoder = Encoder::default();
        encoder.array(if mode == 3 { 4 } else { 3 });
        if mode == 4 {
            encoder.unsigned(2);
        } else {
            SchemaVersion.encode(&mut encoder);
        }
        let id = if mode >= 6 {
            receiving.local_key_id()
        } else {
            key.local_key_id()
        };
        id.encode(&mut encoder);
        let secret = match mode {
            0 => [0x12; 32],
            7 => [0x40; 32],
            _ => [0x11; 32],
        };
        encoder.bytes(if mode == 1 { &secret[..31] } else { &secret });
        let mut plaintext = encoder.into_bytes();
        match mode {
            2 => plaintext.push(0),
            5 => {
                plaintext.pop();
            }
            _ => {}
        }
        let record =
            seal_local_record(&wrapping, binding(), &plaintext, &mut TestEntropy(0x70)).unwrap();
        if mode >= 6 {
            assert!(HpkeReceivingKey::open_local(&wrapping, binding(), id, &record).is_err());
        } else {
            assert!(DeviceSigningKey::open_local(&wrapping, binding(), id, &record).is_err());
        }
    }
}
