use resource_types::codec::WireValue;
use resource_types::recovery::{
    CustodyActor, CustodyDurability, CustodyReceiptClaimV1, SignedCustodyReceiptV1,
};
use resource_types::{
    AccessDomainId, BackupId, CanonicalSet, CustodianId, DeviceId, Ed25519Signature, FactId,
    FileVersionId, LocalStoreId, ObjectId, ProtocolProfileId, RecoveryTargetId, ResourceId,
    ResourceRef, Subject, UserId,
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn custody_receipts_have_strict_schema_one_bytes_and_reject_empty_or_cross_user_claims() {
    for (tag, durability, independent) in [
        (0u8, CustodyDurability::IndependentDurable, true),
        (1u8, CustodyDurability::SameDeviceOrDisk, false),
        (2u8, CustodyDurability::EphemeralBrowserOrigin, false),
    ] {
        assert_eq!(durability.is_independent_durable(), independent);
        assert_eq!(durability.to_canonical_bytes(), [tag]);
        assert_eq!(
            CustodyDurability::from_canonical_bytes(&[tag]),
            Ok(durability)
        );
    }
    assert!(CustodyDurability::from_canonical_bytes(&[3]).is_err());

    let owner = UserId::from_bytes([0x11; 32]);
    let peer = Subject {
        user: owner,
        device: DeviceId::from_bytes([0x12; 32]),
    };
    let custodian = CustodianId::from_bytes([0x13; 32]);

    for actor in [
        CustodyActor::PeerDevice(peer),
        CustodyActor::Custodian(custodian),
    ] {
        let claim = CustodyReceiptClaimV1 {
            profile: ProtocolProfileId::from_bytes([0x21; 32]),
            destination: RecoveryTargetId::from_bytes([0x22; 32]),
            actor,
            custodian_store: LocalStoreId::from_bytes([0x23; 32]),
            owner,
            target: ResourceRef {
                domain: AccessDomainId::from_bytes([0x24; 32]),
                resource: ResourceId::from_bytes([0x25; 32]),
            },
            version: FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes(
                [0x26; 32],
            ))),
            backup: BackupId::from_bytes([0x27; 32]),
            bundle_object: ObjectId::from_bytes([0x28; 32]),
            body_objects: CanonicalSet::new(vec![
                ObjectId::from_bytes([0x31; 32]),
                ObjectId::from_bytes([0x30; 32]),
            ]),
            durability: CustodyDurability::IndependentDurable,
        };
        let claim_bytes = claim.to_canonical_bytes();
        assert_eq!(
            CustodyReceiptClaimV1::from_canonical_bytes(&claim_bytes),
            Ok(claim.clone())
        );
        for end in 0..claim_bytes.len() {
            assert!(CustodyReceiptClaimV1::from_canonical_bytes(&claim_bytes[..end]).is_err());
        }
        let mut trailing = claim_bytes.clone();
        trailing.push(0);
        assert!(CustodyReceiptClaimV1::from_canonical_bytes(&trailing).is_err());
        let mut bad_version = claim_bytes.clone();
        bad_version[1] = 2;
        assert!(CustodyReceiptClaimV1::from_canonical_bytes(&bad_version).is_err());
        let mut bad_tag = claim_bytes.clone();
        bad_tag[4] ^= 1;
        assert!(CustodyReceiptClaimV1::from_canonical_bytes(&bad_tag).is_err());

        let signed = SignedCustodyReceiptV1 {
            claim,
            signature: Ed25519Signature::from_bytes([0x99; 64]),
        };
        let signed_bytes = signed.to_canonical_bytes();
        assert_eq!(
            SignedCustodyReceiptV1::from_canonical_bytes(&signed_bytes),
            Ok(signed.clone())
        );
        assert_eq!(signed.id(), ObjectId::for_stored_object(&signed_bytes));
        for end in 0..signed_bytes.len() {
            assert!(SignedCustodyReceiptV1::from_canonical_bytes(&signed_bytes[..end]).is_err());
        }
        let mut signed_bad_version = signed_bytes.clone();
        signed_bad_version[1] = 2;
        assert!(SignedCustodyReceiptV1::from_canonical_bytes(&signed_bad_version).is_err());
    }

    // Empty body_objects and cross-user PeerDevice claims fail closed.
    let mut empty_objects = CustodyReceiptClaimV1 {
        profile: ProtocolProfileId::from_bytes([0x21; 32]),
        destination: RecoveryTargetId::from_bytes([0x22; 32]),
        actor: CustodyActor::Custodian(custodian),
        custodian_store: LocalStoreId::from_bytes([0x23; 32]),
        owner,
        target: ResourceRef {
            domain: AccessDomainId::from_bytes([0x24; 32]),
            resource: ResourceId::from_bytes([0x25; 32]),
        },
        version: FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes(
            [0x26; 32],
        ))),
        backup: BackupId::from_bytes([0x27; 32]),
        bundle_object: ObjectId::from_bytes([0x28; 32]),
        body_objects: CanonicalSet::new(Vec::new()),
        durability: CustodyDurability::IndependentDurable,
    };
    assert!(empty_objects.validate().is_err());
    assert!(
        CustodyReceiptClaimV1::from_canonical_bytes(&empty_objects.to_canonical_bytes()).is_err()
    );

    empty_objects.body_objects = CanonicalSet::new(vec![ObjectId::from_bytes([0x30; 32])]);
    empty_objects.actor = CustodyActor::PeerDevice(Subject {
        user: UserId::from_bytes([0x99; 32]),
        device: DeviceId::from_bytes([0x12; 32]),
    });
    assert!(empty_objects.validate().is_err());
    assert!(
        CustodyReceiptClaimV1::from_canonical_bytes(&empty_objects.to_canonical_bytes()).is_err()
    );
}
