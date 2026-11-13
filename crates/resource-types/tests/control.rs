use resource_types::codec::{DecodeError, WireValue};
use resource_types::control::ControlScope;
use resource_types::{AccessDomainId, UserId};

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
