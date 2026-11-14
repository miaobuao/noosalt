use resource_types::codec::{DecodeError, WireValue};
use resource_types::control::ControlScope;
use resource_types::{
    AccessDomainId, DeviceId, DeviceRef, ObjectId, Subject, UserControlId, UserId,
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn scope_tags_separate_identical_user_and_domain_bytes() {
    let user = ControlScope::User(UserId::from_bytes([7; 32]));
    let domain = ControlScope::Domain(AccessDomainId::from_bytes([7; 32]));
    assert_ne!(user.to_canonical_bytes(), domain.to_canonical_bytes());
    for scope in [user, domain] {
        let bytes = scope.to_canonical_bytes();
        assert_eq!(ControlScope::from_canonical_bytes(&bytes), Ok(scope));
        for end in 0..bytes.len() {
            assert!(ControlScope::from_canonical_bytes(&bytes[..end]).is_err());
        }
    }
    let mut bytes = domain.to_canonical_bytes();
    bytes[1] = 2;
    assert_eq!(
        ControlScope::from_canonical_bytes(&bytes),
        Err(DecodeError::UnsupportedProfile)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn public_subject_and_device_cut_keep_exact_nested_wire_bytes_without_proving_identity() {
    let subject = Subject {
        user: UserId::from_bytes([1; 32]),
        device: DeviceId::from_bytes([2; 32]),
    };
    let reference = DeviceRef {
        subject,
        control: UserControlId::from_object_id(ObjectId::from_bytes([3; 32])),
    };
    let mut subject_bytes = vec![0x82, 0x58, 0x20];
    subject_bytes.extend([1; 32]);
    subject_bytes.extend([0x58, 0x20]);
    subject_bytes.extend([2; 32]);
    let mut reference_bytes = vec![0x82];
    reference_bytes.extend_from_slice(&subject_bytes);
    reference_bytes.extend([0x58, 0x20]);
    reference_bytes.extend([3; 32]);
    assert_eq!(subject.to_canonical_bytes(), subject_bytes);
    assert_eq!(reference.to_canonical_bytes(), reference_bytes);
    assert_eq!(Subject::from_canonical_bytes(&subject_bytes), Ok(subject));
    assert_eq!(
        DeviceRef::from_canonical_bytes(&reference_bytes),
        Ok(reference)
    );
    for end in 0..subject_bytes.len() {
        assert!(Subject::from_canonical_bytes(&subject_bytes[..end]).is_err());
    }
    for end in 0..reference_bytes.len() {
        assert!(DeviceRef::from_canonical_bytes(&reference_bytes[..end]).is_err());
    }
    for count in [0x81, 0x83] {
        let mut wrong_subject = subject_bytes.clone();
        wrong_subject[0] = count;
        assert!(Subject::from_canonical_bytes(&wrong_subject).is_err());
        let mut wrong_reference = reference_bytes.clone();
        wrong_reference[0] = count;
        assert!(DeviceRef::from_canonical_bytes(&wrong_reference).is_err());
    }
    subject_bytes.push(0);
    reference_bytes.push(0);
    assert!(Subject::from_canonical_bytes(&subject_bytes).is_err());
    assert!(DeviceRef::from_canonical_bytes(&reference_bytes).is_err());
}
