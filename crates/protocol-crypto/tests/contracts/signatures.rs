use protocol_crypto::{
    CryptoError, CustodianSigner, CustodianSigningKey, DeviceSigner, DeviceSigningKey,
    DeviceSigningPurpose, ManagementSigner, ManagementSigningKey, SigningDomain,
    sign_custodian_receipt, sign_device_custody_receipt, verify_custody_receipt_signature,
    verify_ed25519_public_key, verify_ed25519_signature,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::recovery::{
    CustodyActor, CustodyDurability, CustodyReceiptClaimV1, SignedCustodyReceiptV1,
};
use protocol_types::replication::{DeviceSessionProof, SessionRole};
use protocol_types::{
    AccessDomainId, BackupId, CanonicalSet, CustodianId, DeviceId, Ed25519Signature, FactId,
    FileVersionId, LocalStoreId, ObjectId, ProtocolProfileId, RecoveryTargetId, ResourceId,
    ResourceRef, Subject, UserId,
};

use super::support::{FailingEntropy, TestEntropy};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn session_signature_matches_independent_cbor_noble_blake3_and_node_ed25519_vector() {
    let bytes = hex::decode(include_str!("../vectors/device_session.v1.hex").trim()).unwrap();
    let proof = DeviceSessionProof::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(proof.to_canonical_bytes(), bytes);
    assert_eq!(proof.role, SessionRole::Responder);
    let device = DeviceSigningKey::generate(&mut TestEntropy(0x11)).unwrap();
    assert_eq!(
        proof.transcript.responder.subject.device,
        device.device_id()
    );
    assert_eq!(
        device
            .sign_device(
                DeviceSigningPurpose::SessionAuthentication,
                &proof.body_bytes()
            )
            .unwrap(),
        proof.signature,
    );
    verify_ed25519_signature(
        device.device_id().as_bytes(),
        SigningDomain::SessionAuthentication,
        &proof.body_bytes(),
        &proof.signature,
    )
    .unwrap();
    let body = proof.body_bytes();
    for index in 0..body.len() {
        let mut changed = body.clone();
        changed[index] ^= 1;
        assert_eq!(
            verify_ed25519_signature(
                device.device_id().as_bytes(),
                SigningDomain::SessionAuthentication,
                &changed,
                &proof.signature
            ),
            Err(CryptoError::InvalidSignature)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn device_signatures_bind_all_bytes_and_separate_purposes() {
    let device = DeviceSigningKey::generate(&mut TestEntropy(0x55)).unwrap();
    assert_eq!(
        hex::encode(device.device_id().as_bytes()),
        "c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242"
    );
    let purposes = [
        DeviceSigningPurpose::LocalAuthentication,
        DeviceSigningPurpose::SessionAuthentication,
        DeviceSigningPurpose::Registration,
        DeviceSigningPurpose::UserRequest,
        DeviceSigningPurpose::DomainRequest,
        DeviceSigningPurpose::ContentFact,
        DeviceSigningPurpose::CustodyReceipt,
    ];
    for purpose in purposes {
        let signature = device.sign_device(purpose, b"\x82\x01\x40").unwrap();
        for other in purposes {
            assert_eq!(
                verify_ed25519_signature(
                    device.device_id().as_bytes(),
                    other.domain(),
                    b"\x82\x01\x40",
                    &signature,
                )
                .is_ok(),
                purpose == other,
            );
        }
        assert_eq!(
            verify_ed25519_signature(
                device.device_id().as_bytes(),
                purpose.domain(),
                b"\x82\x01\x41",
                &signature,
            ),
            Err(CryptoError::InvalidSignature),
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn management_keys_are_independent_and_have_a_separate_possession_proof() {
    let scope = ControlScope::Domain(AccessDomainId::from_bytes([1; 32]));
    let mut entropy = TestEntropy(0x55);
    let device = DeviceSigningKey::generate(&mut entropy).unwrap();
    let manager = ManagementSigningKey::generate(scope, &mut entropy).unwrap();
    assert_ne!(
        device.device_id().as_bytes(),
        manager.public_key().as_bytes()
    );
    assert_eq!(manager.scope(), scope);
    let signature = manager.sign_control(b"request").unwrap();
    verify_ed25519_signature(
        manager.public_key().as_bytes(),
        SigningDomain::DomainControl,
        b"request",
        &signature,
    )
    .unwrap();
    for domain in [
        SigningDomain::UserControl,
        SigningDomain::ManagementPossession,
    ] {
        assert_eq!(
            verify_ed25519_signature(
                manager.public_key().as_bytes(),
                domain,
                b"request",
                &signature
            ),
            Err(CryptoError::InvalidSignature),
        );
    }
    let proof = manager.prove_possession(b"appointment").unwrap();
    verify_ed25519_signature(
        manager.public_key().as_bytes(),
        SigningDomain::ManagementPossession,
        b"appointment",
        &proof,
    )
    .unwrap();
    assert_eq!(
        verify_ed25519_signature(
            device.device_id().as_bytes(),
            SigningDomain::DomainControl,
            b"request",
            &signature,
        ),
        Err(CryptoError::InvalidSignature),
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn weak_noncanonical_and_invalid_device_keys_fail_closed() {
    let device = DeviceSigningKey::generate(&mut TestEntropy(0x55)).unwrap();
    verify_ed25519_public_key(device.device_id().as_bytes()).unwrap();
    let signature = device
        .sign_device(DeviceSigningPurpose::ContentFact, b"body")
        .unwrap();
    let mut identity = [0; 32];
    identity[0] = 1;
    let mut invalid = [0; 32];
    invalid[0] = 2;
    let mut noncanonical = [0xff; 32];
    noncanonical[0] = 0xee;
    noncanonical[31] = 0x7f;
    for key in [[0; 32], identity, invalid, noncanonical] {
        assert_eq!(
            verify_ed25519_public_key(&key),
            Err(CryptoError::InvalidVerificationKey),
        );
        assert_eq!(
            verify_ed25519_signature(&key, SigningDomain::ContentFact, b"body", &signature),
            Err(CryptoError::InvalidVerificationKey),
        );
    }
    for index in 0..64 {
        let mut changed = *signature.as_bytes();
        changed[index] ^= 1;
        assert_eq!(
            verify_ed25519_signature(
                device.device_id().as_bytes(),
                SigningDomain::ContentFact,
                b"body",
                &Ed25519Signature::from_bytes(changed),
            ),
            Err(CryptoError::InvalidSignature),
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn custody_receipts_separate_device_and_custodian_domains_and_precheck_signers() {
    struct CountingDeviceSigner<'a> {
        inner: &'a DeviceSigningKey,
        calls: std::cell::Cell<usize>,
    }

    impl DeviceSigner for CountingDeviceSigner<'_> {
        fn device_id(&self) -> DeviceId {
            self.inner.device_id()
        }

        fn sign_device(
            &self,
            purpose: DeviceSigningPurpose,
            canonical_body: &[u8],
        ) -> Result<Ed25519Signature, CryptoError> {
            self.calls.set(self.calls.get() + 1);
            self.inner.sign_device(purpose, canonical_body)
        }
    }

    struct CountingCustodianSigner<'a> {
        inner: &'a CustodianSigningKey,
        calls: std::cell::Cell<usize>,
    }

    impl CustodianSigner for CountingCustodianSigner<'_> {
        fn custodian_id(&self) -> CustodianId {
            self.inner.custodian_id()
        }

        fn sign_custody_receipt(
            &self,
            canonical_body: &[u8],
        ) -> Result<Ed25519Signature, CryptoError> {
            self.calls.set(self.calls.get() + 1);
            self.inner.sign_custody_receipt(canonical_body)
        }
    }

    let owner = UserId::from_bytes([0x10; 32]);
    let peer_key = DeviceSigningKey::generate(&mut TestEntropy(0x31)).unwrap();
    let other_device = DeviceSigningKey::generate(&mut TestEntropy(0x32)).unwrap();
    let custodian_key = CustodianSigningKey::generate(&mut TestEntropy(0x33)).unwrap();
    let other_custodian = CustodianSigningKey::generate(&mut TestEntropy(0x34)).unwrap();

    let base_claim = CustodyReceiptClaimV1 {
        profile: ProtocolProfileId::from_bytes([1; 32]),
        destination: RecoveryTargetId::from_bytes([2; 32]),
        actor: CustodyActor::PeerDevice(Subject {
            user: owner,
            device: peer_key.device_id(),
        }),
        custodian_store: LocalStoreId::from_bytes([3; 32]),
        owner,
        target: ResourceRef {
            domain: AccessDomainId::from_bytes([4; 32]),
            resource: ResourceId::from_bytes([9; 32]),
        },
        version: FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([5; 32]))),
        backup: BackupId::from_bytes([6; 32]),
        bundle_object: ObjectId::from_bytes([7; 32]),
        body_objects: CanonicalSet::new(vec![ObjectId::from_bytes([8; 32])]),
        durability: CustodyDurability::IndependentDurable,
    };

    let wrong_device = CountingDeviceSigner {
        inner: &other_device,
        calls: std::cell::Cell::new(0),
    };
    assert_eq!(
        sign_device_custody_receipt(base_claim.clone(), &wrong_device),
        Err(CryptoError::SigningKeyMismatch),
    );
    assert_eq!(wrong_device.calls.get(), 0);

    let mut invalid_claim = base_claim.clone();
    invalid_claim.body_objects = CanonicalSet::new(Vec::new());
    let peer_signer = CountingDeviceSigner {
        inner: &peer_key,
        calls: std::cell::Cell::new(0),
    };
    assert_eq!(
        sign_device_custody_receipt(invalid_claim, &peer_signer),
        Err(CryptoError::InvalidCipherObject),
    );
    assert_eq!(peer_signer.calls.get(), 0);

    let device_receipt = sign_device_custody_receipt(base_claim.clone(), &peer_signer).unwrap();
    assert_eq!(peer_signer.calls.get(), 1);
    verify_custody_receipt_signature(&device_receipt).unwrap();

    // Cross-actor confusion: reinterpreting the same public key bytes as a Custodian fails domain separation.
    let cross_actor = SignedCustodyReceiptV1 {
        claim: CustodyReceiptClaimV1 {
            actor: CustodyActor::Custodian(CustodianId::from_bytes(
                *peer_key.device_id().as_bytes(),
            )),
            ..base_claim.clone()
        },
        signature: device_receipt.signature,
    };
    assert_eq!(
        verify_custody_receipt_signature(&cross_actor),
        Err(CryptoError::InvalidSignature),
    );

    let custodian_claim = CustodyReceiptClaimV1 {
        actor: CustodyActor::Custodian(custodian_key.custodian_id()),
        ..base_claim
    };
    let wrong_custodian = CountingCustodianSigner {
        inner: &other_custodian,
        calls: std::cell::Cell::new(0),
    };
    assert_eq!(
        sign_custodian_receipt(custodian_claim.clone(), &wrong_custodian),
        Err(CryptoError::SigningKeyMismatch),
    );
    assert_eq!(wrong_custodian.calls.get(), 0);

    let custodian_signer = CountingCustodianSigner {
        inner: &custodian_key,
        calls: std::cell::Cell::new(0),
    };
    let custodian_receipt =
        sign_custodian_receipt(custodian_claim.clone(), &custodian_signer).unwrap();
    assert_eq!(custodian_signer.calls.get(), 1);
    verify_custody_receipt_signature(&custodian_receipt).unwrap();

    let mut tampered = custodian_receipt.clone();
    tampered.claim.backup = BackupId::from_bytes([0xff; 32]);
    assert_eq!(
        verify_custody_receipt_signature(&tampered),
        Err(CryptoError::InvalidSignature),
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn entropy_failure_produces_neither_device_nor_management_nor_custodian_key() {
    assert!(matches!(
        DeviceSigningKey::generate(&mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable),
    ));
    assert!(matches!(
        ManagementSigningKey::generate(
            ControlScope::Domain(AccessDomainId::from_bytes([1; 32])),
            &mut FailingEntropy(1),
        ),
        Err(CryptoError::EntropyUnavailable),
    ));
    assert!(matches!(
        CustodianSigningKey::generate(&mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable),
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ceremony_secret_and_pairing_invitation_signatures_separate_every_domain() {
    use protocol_crypto::CeremonySecret;

    assert!(matches!(
        CeremonySecret::generate(&mut FailingEntropy(1)),
        Err(CryptoError::EntropyUnavailable),
    ));
    let secret = CeremonySecret::from_bytes([0x5a; 32]);
    let other = CeremonySecret::from_bytes([0x5b; 32]);
    assert_eq!(format!("{secret:?}"), "CeremonySecret([REDACTED])");
    assert_ne!(
        secret.pairing_ceremony_id().as_bytes(),
        secret.invitation_id().as_bytes()
    );
    assert_ne!(secret, other);

    let transcript = b"canonical-transcript";
    let pair_mac = secret.sign_pairing_mac(transcript);
    let invite_mac = secret.sign_invitation_mac(transcript);
    assert_ne!(pair_mac, invite_mac);
    secret.verify_pairing_mac(transcript, &pair_mac).unwrap();
    secret
        .verify_invitation_mac(transcript, &invite_mac)
        .unwrap();
    assert_eq!(
        secret.verify_pairing_mac(transcript, &invite_mac),
        Err(CryptoError::InvalidSignature)
    );
    assert_eq!(
        secret.verify_invitation_mac(transcript, &pair_mac),
        Err(CryptoError::InvalidSignature)
    );
    assert_eq!(
        other.verify_pairing_mac(transcript, &pair_mac),
        Err(CryptoError::InvalidSignature)
    );

    let device = DeviceSigningKey::generate(&mut TestEntropy(0x21)).unwrap();
    let purposes = [
        DeviceSigningPurpose::PairingOffer,
        DeviceSigningPurpose::PairingAuthentication,
        DeviceSigningPurpose::DomainInvitation,
        DeviceSigningPurpose::InvitationClaim,
        DeviceSigningPurpose::SignedGrant,
    ];
    for (idx, &purpose) in purposes.iter().enumerate() {
        let sig = device.sign_device(purpose, transcript).unwrap();
        verify_ed25519_signature(
            device.device_id().as_bytes(),
            purpose.domain(),
            transcript,
            &sig,
        )
        .unwrap();
        for (other_idx, &other_purpose) in purposes.iter().enumerate() {
            if other_idx != idx {
                assert_eq!(
                    verify_ed25519_signature(
                        device.device_id().as_bytes(),
                        other_purpose.domain(),
                        transcript,
                        &sig,
                    ),
                    Err(CryptoError::InvalidSignature)
                );
            }
        }
    }

    let ticket_pk = secret.ticket_public_key();
    assert_eq!(ticket_pk, secret.ticket_public_key());
    assert_ne!(ticket_pk, other.ticket_public_key());
    let ticket_sig = secret.sign_grant_ticket_claim(transcript);
    CeremonySecret::verify_grant_ticket_claim(&ticket_pk, transcript, &ticket_sig).unwrap();
    assert_eq!(
        CeremonySecret::verify_grant_ticket_claim(
            &other.ticket_public_key(),
            transcript,
            &ticket_sig
        ),
        Err(CryptoError::InvalidSignature)
    );
    assert_eq!(
        CeremonySecret::verify_grant_ticket_claim(&ticket_pk, b"tampered", &ticket_sig),
        Err(CryptoError::InvalidSignature)
    );
    assert_eq!(
        verify_ed25519_signature(
            &ticket_pk,
            SigningDomain::InvitationClaim,
            transcript,
            &ticket_sig
        ),
        Err(CryptoError::InvalidSignature)
    );
}
