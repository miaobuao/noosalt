use protocol_crypto::{
    CustodianSigner, CustodianSigningKey, DeviceSigner, DeviceSigningKey, RecoveryReceivingKey,
    seal_recovery_bundle, sign_custodian_receipt,
};
use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
use protocol_types::recovery::{
    CustodyActor, CustodyDurability, CustodyReceiptClaimV1, RecoveryEnvelopeContextV1,
};
use protocol_types::{
    AccessDomainId, BackupId, CanonicalSet, FactId, FileVersionId, LocalStoreId, ObjectId,
    ProtocolProfileId, RecoveryTargetId, ResourceId, ResourceRef, Subject, UserId,
};

use super::{
    FileProtectionBinding, FileProtectionEvent, RecoveryTargetEvent, RecoveryTargetPhase,
    RecoveryTargetSpec, StoredRecoveryBundle,
};

struct FixedEntropy(u8);

impl protocol_crypto::EntropySource for FixedEntropy {
    fn fill_256_bits(
        &mut self,
        out: &mut [u8; 32],
    ) -> Result<(), protocol_crypto::EntropyUnavailable> {
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = self.0.wrapping_add(u8::try_from(i).unwrap());
        }
        self.0 = self.0.wrapping_add(17);
        Ok(())
    }
}

#[test]
fn protection_journal_and_bundle_records_enforce_strict_schema_one_invariants() {
    let user = UserId::from_bytes([0x11; 32]);
    let local_device = DeviceSigningKey::generate(&mut FixedEntropy(0x21)).unwrap();
    let peer_device = DeviceSigningKey::generate(&mut FixedEntropy(0x22)).unwrap();
    let custodian = CustodianSigningKey::generate(&mut FixedEntropy(0x23)).unwrap();
    let recovery_key = RecoveryReceivingKey::derive(&[0x24; 32]);
    let approver = Subject {
        user,
        device: local_device.device_id(),
    };
    let target_id = RecoveryTargetId::from_bytes([0x31; 32]);
    let resource = ResourceRef {
        domain: AccessDomainId::from_bytes([0x41; 32]),
        resource: ResourceId::from_bytes([0x42; 32]),
    };
    let version =
        FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([0x43; 32])));
    let backup = BackupId::from_bytes([0x44; 32]);
    let profile = ProtocolProfileId::from_bytes([0x45; 32]);

    for durability in [
        CustodyDurability::SameDeviceOrDisk,
        CustodyDurability::EphemeralBrowserOrigin,
    ] {
        let mut enc = Encoder::default();
        enc.array(3);
        SchemaVersion.encode(&mut enc);
        CustodyActor::Custodian(custodian.custodian_id()).encode(&mut enc);
        durability.encode(&mut enc);
        assert!(RecoveryTargetSpec::from_canonical_bytes(&enc.into_bytes()).is_err());
    }

    let valid_spec = RecoveryTargetSpec {
        actor: CustodyActor::PeerDevice(Subject {
            user,
            device: peer_device.device_id(),
        }),
        durability: CustodyDurability::IndependentDurable,
    };
    assert_eq!(
        RecoveryTargetSpec::from_canonical_bytes(&valid_spec.to_canonical_bytes()).unwrap(),
        valid_spec
    );
    assert_eq!(
        RecoveryTargetPhase::from_canonical_bytes(
            &RecoveryTargetPhase::Approved.to_canonical_bytes()
        )
        .unwrap(),
        RecoveryTargetPhase::Approved
    );
    assert_eq!(
        RecoveryTargetPhase::from_canonical_bytes(
            &RecoveryTargetPhase::Revoked.to_canonical_bytes()
        )
        .unwrap(),
        RecoveryTargetPhase::Revoked
    );

    let approve = RecoveryTargetEvent::Approve {
        approver,
        id: target_id,
        spec: valid_spec,
    };
    assert_eq!(
        RecoveryTargetEvent::from_canonical_bytes(&approve.to_canonical_bytes()).unwrap(),
        approve
    );

    // Self-device approval in wire event is rejected on decode.
    let self_approve = RecoveryTargetEvent::Approve {
        approver,
        id: target_id,
        spec: RecoveryTargetSpec {
            actor: CustodyActor::PeerDevice(approver),
            durability: CustodyDurability::IndependentDurable,
        },
    };
    assert!(RecoveryTargetEvent::from_canonical_bytes(&self_approve.to_canonical_bytes()).is_err());

    let binding = FileProtectionBinding {
        requester: approver,
        target: resource,
        version,
        profile,
        backup,
        bundle_object: ObjectId::from_bytes([0x51; 32]),
        body_objects: CanonicalSet::new(vec![ObjectId::from_bytes([0x52; 32])]),
    };
    let prepare = FileProtectionEvent::Prepare(Box::new(binding.clone()));
    assert_eq!(
        FileProtectionEvent::from_canonical_bytes(&prepare.to_canonical_bytes()).unwrap(),
        prepare
    );

    let mut empty_binding = binding.clone();
    empty_binding.body_objects = CanonicalSet::new(Vec::new());
    assert!(
        FileProtectionBinding::from_canonical_bytes(&empty_binding.to_canonical_bytes()).is_err()
    );

    let receipt = sign_custodian_receipt(
        CustodyReceiptClaimV1 {
            profile,
            destination: target_id,
            actor: CustodyActor::Custodian(custodian.custodian_id()),
            custodian_store: LocalStoreId::from_bytes([0x61; 32]),
            owner: user,
            target: resource,
            version,
            backup,
            bundle_object: binding.bundle_object,
            body_objects: binding.body_objects.clone(),
            durability: CustodyDurability::IndependentDurable,
        },
        &custodian,
    )
    .unwrap();
    let record_receipt = FileProtectionEvent::RecordReceipt {
        observer: approver,
        receipt: Box::new(receipt.clone()),
    };
    assert_eq!(
        FileProtectionEvent::from_canonical_bytes(&record_receipt.to_canonical_bytes()).unwrap(),
        record_receipt
    );

    let wrong_observer = FileProtectionEvent::RecordReceipt {
        observer: Subject {
            user: UserId::from_bytes([0x99; 32]),
            device: approver.device,
        },
        receipt: Box::new(receipt),
    };
    assert!(
        FileProtectionEvent::from_canonical_bytes(&wrong_observer.to_canonical_bytes()).is_err()
    );

    let bundle = seal_recovery_bundle(
        &RecoveryEnvelopeContextV1 {
            user,
            backup,
            profile,
        },
        recovery_key.public_key(),
        b"bundle-payload",
        &mut FixedEntropy(0x70),
    )
    .unwrap();
    let stored = StoredRecoveryBundle {
        owner: user,
        target: resource,
        version,
        backup,
        bundle,
    };
    assert_eq!(
        StoredRecoveryBundle::from_canonical_bytes(&stored.to_canonical_bytes()).unwrap(),
        stored
    );
    let mut mismatched = stored;
    mismatched.backup = BackupId::from_bytes([0xee; 32]);
    assert!(StoredRecoveryBundle::from_canonical_bytes(&mismatched.to_canonical_bytes()).is_err());
}
