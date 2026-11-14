use resource_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, DeviceSigningPurpose, ManagementSigner,
    ManagementSigningKey, SigningDomain, verify_ed25519_signature,
};
use resource_types::codec::WireValue;
use resource_types::control::ControlScope;
use resource_types::replication::{DeviceSessionProof, SessionRole};
use resource_types::{AccessDomainId, Ed25519Signature};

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
fn entropy_failure_produces_neither_device_nor_management_key() {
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
}
