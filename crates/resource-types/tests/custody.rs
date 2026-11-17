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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn custody_wire_protocol_and_cold_inventory_enforce_canonical_bounds_and_correlation() {
    use resource_types::RetentionRootId;
    use resource_types::cipher::{
        CipherHeaderV1, CipherKind, CipherObjectV1, CipherProfile, ObjectNonce,
    };
    use resource_types::codec::DecodeError;
    use resource_types::local::LocalRecordPurpose;
    use resource_types::recovery::{
        EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1, RecoveryKeyEnvelopeV1,
        RecoveryPublicKey,
    };
    use resource_types::replication::{
        CustodyBackupEntryV1, CustodyBackupInventory, CustodyOfferV1, RecoveryCustodyRequest,
        RecoveryCustodyResponse, RecoveryStreamScope, ReplicaBodyScope, ReplicaCustodyRequest,
        ReplicaCustodyResponse, ReplicaCustodyScope, ReplicaMetadataScope,
        ReplicaResourceSealScope, ReplicaStreamScope,
    };

    let owner = UserId::from_bytes([0x41; 32]);
    let other_user = UserId::from_bytes([0x42; 32]);
    let destination = RecoveryTargetId::from_bytes([0x43; 32]);
    let backup = BackupId::from_bytes([0x44; 32]);
    let profile = ProtocolProfileId::from_bytes([0x45; 32]);
    let target = ResourceRef {
        domain: AccessDomainId::from_bytes([0x46; 32]),
        resource: ResourceId::from_bytes([0x47; 32]),
    };
    let version =
        FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([0x48; 32])));

    assert_ne!(
        RetentionRootId::for_recovery_bundle(owner, backup),
        RetentionRootId::for_custody_bundle(owner, destination, backup)
    );
    assert_ne!(
        RetentionRootId::for_custody_bundle(owner, destination, backup),
        RetentionRootId::for_custody_bundle(other_user, destination, backup)
    );
    assert_eq!(LocalRecordPurpose::CustodyBundle.to_canonical_bytes(), [14]);
    assert_eq!(
        LocalRecordPurpose::from_canonical_bytes(&[14]),
        Ok(LocalRecordPurpose::CustodyBundle)
    );
    assert!(LocalRecordPurpose::from_canonical_bytes(&[15]).is_err());

    let scope = ReplicaCustodyScope {
        destination,
        backup,
    };
    let scope_bytes = scope.to_canonical_bytes();
    assert_eq!(scope_bytes.len(), ReplicaCustodyScope::ENCODED_LEN);
    assert!(scope_bytes.len() <= ReplicaStreamScope::MAX_ENCODED_LEN);
    assert_eq!(
        ReplicaCustodyScope::from_canonical_bytes(&scope_bytes),
        Ok(scope)
    );
    assert_eq!(
        ReplicaStreamScope::from_canonical_bytes(&scope_bytes),
        Ok(ReplicaStreamScope::Custody(scope))
    );
    assert_eq!(
        ReplicaMetadataScope::from_canonical_bytes(&scope_bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ReplicaBodyScope::from_canonical_bytes(&scope_bytes),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ReplicaResourceSealScope::from_canonical_bytes(&scope_bytes),
        Err(DecodeError::UnsupportedProfile)
    );

    let recovery_scope_bytes = RecoveryStreamScope::Custody.to_canonical_bytes();
    assert_eq!(
        recovery_scope_bytes.len(),
        RecoveryStreamScope::MAX_ENCODED_LEN
    );
    assert_eq!(
        RecoveryStreamScope::from_canonical_bytes(&recovery_scope_bytes),
        Ok(RecoveryStreamScope::Custody)
    );

    let bundle = EncryptedRecoveryBundleV1 {
        context: RecoveryEnvelopeContextV1 {
            user: owner,
            backup,
            profile,
        },
        cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
        nonce: ObjectNonce::from_bytes([0x51; 24]),
        envelope: RecoveryKeyEnvelopeV1 {
            recipient: RecoveryPublicKey::from_bytes([0x52; 32]),
            encapsulated_key: [0x53; 32],
            ciphertext: [0x54; 48],
        },
        ciphertext: vec![0x55; 24],
    };
    let chunk = CipherObjectV1 {
        header: CipherHeaderV1 {
            kind: CipherKind::DataChunk,
            domain_id: target.domain,
            cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
            plaintext_length: 4,
            storage_children: CanonicalSet::new(Vec::new()),
            nonce: ObjectNonce::from_bytes([0x61; 24]),
        },
        ciphertext: vec![0x62; 20],
    };
    let chunk_id = chunk.id();

    let offer = CustodyOfferV1 {
        profile,
        destination,
        target,
        version,
        backup,
        bundle: bundle.clone(),
        body_objects: CanonicalSet::new(vec![chunk_id]),
    };
    let offer_req = ReplicaCustodyRequest::Offer(Box::new(offer.clone()));
    assert_eq!(
        ReplicaCustodyRequest::from_canonical_bytes(&offer_req.to_canonical_bytes()),
        Ok(offer_req.clone())
    );
    let mut bad_offer = offer.clone();
    bad_offer.backup = BackupId::from_bytes([0xee; 32]);
    assert_eq!(bad_offer.validate(), Err(DecodeError::InvalidValue));
    assert_eq!(
        CustodyOfferV1::from_canonical_bytes(&bad_offer.to_canonical_bytes()),
        Err(DecodeError::InvalidValue)
    );

    let receipt = SignedCustodyReceiptV1 {
        claim: CustodyReceiptClaimV1 {
            profile,
            destination,
            actor: CustodyActor::Custodian(CustodianId::from_bytes([0x71; 32])),
            custodian_store: LocalStoreId::from_bytes([0x72; 32]),
            owner,
            target,
            version,
            backup,
            bundle_object: bundle.id(),
            body_objects: CanonicalSet::new(vec![chunk_id]),
            durability: CustodyDurability::IndependentDurable,
        },
        signature: Ed25519Signature::from_bytes([0x73; 64]),
    };
    let receipt_resp = ReplicaCustodyResponse::Receipt(Box::new(receipt));
    assert!(receipt_resp.matches_request(&offer_req, scope, owner));
    assert!(!receipt_resp.matches_request(&offer_req, scope, other_user));
    assert!(!receipt_resp.matches_request(&ReplicaCustodyRequest::CheckBundle, scope, owner));

    let bundle_resp = ReplicaCustodyResponse::Bundle(Box::new(bundle.clone()));
    assert!(bundle_resp.matches_request(&ReplicaCustodyRequest::CheckBundle, scope, owner));
    assert!(!bundle_resp.matches_request(&ReplicaCustodyRequest::CheckBundle, scope, other_user));

    let body_resp = ReplicaCustodyResponse::BodyObject(Box::new(chunk.clone()));
    assert!(body_resp.matches_request(
        &ReplicaCustodyRequest::CheckBodyObject(chunk_id),
        scope,
        owner,
    ));
    assert!(!body_resp.matches_request(
        &ReplicaCustodyRequest::CheckBodyObject(ObjectId::from_bytes([0x99; 32])),
        scope,
        owner,
    ));

    // Cold recovery inventory: canonical ordering, duplicate rejection, and zero untrusted preallocation.
    let entry_hi = CustodyBackupEntryV1 {
        destination: RecoveryTargetId::from_bytes([0x82; 32]),
        backup: BackupId::from_bytes([0x01; 32]),
        target,
        version,
        bundle_object: bundle.id(),
    };
    let entry_lo = CustodyBackupEntryV1 {
        destination: RecoveryTargetId::from_bytes([0x81; 32]),
        backup: BackupId::from_bytes([0x02; 32]),
        target,
        version,
        bundle_object: bundle.id(),
    };
    assert_eq!(
        CustodyBackupInventory::new(vec![entry_lo, entry_lo]),
        Err(DecodeError::NonCanonical)
    );
    let inventory = CustodyBackupInventory::new(vec![entry_hi, entry_lo]).unwrap();
    assert_eq!(inventory.as_slice(), &[entry_lo, entry_hi]);
    let inv_resp = RecoveryCustodyResponse::Inventory(inventory);
    assert_eq!(
        RecoveryCustodyResponse::from_canonical_bytes(&inv_resp.to_canonical_bytes()),
        Ok(inv_resp.clone())
    );
    assert!(inv_resp.matches_request(&RecoveryCustodyRequest::Inventory, owner));
    assert!(
        !RecoveryCustodyResponse::Unavailable
            .matches_request(&RecoveryCustodyRequest::Inventory, owner)
    );

    let mut out_of_order = vec![0x82];
    out_of_order.extend_from_slice(&entry_hi.to_canonical_bytes());
    out_of_order.extend_from_slice(&entry_lo.to_canonical_bytes());
    assert_eq!(
        CustodyBackupInventory::from_canonical_bytes(&out_of_order),
        Err(DecodeError::NonCanonical)
    );
    let huge_len = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(
        CustodyBackupInventory::from_canonical_bytes(&huge_len),
        Err(DecodeError::Truncated)
    );

    let max_req = RecoveryCustodyRequest::BodyObject {
        destination,
        backup,
        object: chunk_id,
    };
    assert_eq!(
        max_req.to_canonical_bytes().len(),
        RecoveryCustodyRequest::MAX_ENCODED_LEN
    );
    assert!(RecoveryCustodyResponse::BodyObject(Box::new(chunk)).matches_request(&max_req, owner));
    assert!(
        RecoveryCustodyResponse::Bundle(Box::new(bundle)).matches_request(
            &RecoveryCustodyRequest::Bundle {
                destination,
                backup,
            },
            owner,
        )
    );
}
