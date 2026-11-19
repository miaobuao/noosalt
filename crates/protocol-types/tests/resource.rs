use protocol_types::codec::{DecodeError, Encoder, WireValue};
use protocol_types::{
    AccessDomainId, EntryName, InvalidEntryName, ResourceId, ResourceKind, ResourceRef,
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn entry_names_normalize_local_input_but_never_repair_signed_input() {
    let composed = EntryName::new("caf\u{e9}").unwrap();
    assert_eq!(EntryName::new("cafe\u{301}"), Ok(composed.clone()));
    assert_eq!(composed.as_str(), "caf\u{e9}");
    assert_eq!(composed.to_canonical_bytes(), b"\x65caf\xc3\xa9");
    assert_eq!(
        EntryName::from_canonical_bytes(&composed.to_canonical_bytes()),
        Ok(composed)
    );
    let mut noncanonical = Encoder::default();
    noncanonical.text("cafe\u{301}");
    assert_eq!(
        EntryName::from_canonical_bytes(&noncanonical.into_bytes()),
        Err(DecodeError::NonCanonical)
    );
    for input in ["", ".", "..", "a/b", "a\\b", "\0", "a\0b"] {
        assert_eq!(EntryName::new(input), Err(InvalidEntryName));
        let mut encoder = Encoder::default();
        encoder.text(input);
        assert_eq!(
            EntryName::from_canonical_bytes(&encoder.into_bytes()),
            Err(DecodeError::InvalidValue)
        );
    }
    let long_name = "x".repeat(16_384);
    assert_eq!(EntryName::new(&long_name).unwrap().as_str(), long_name);
    assert_eq!(
        EntryName::from_canonical_bytes(b"\x61\xff"),
        Err(DecodeError::InvalidUtf8)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_references_and_kinds_have_one_canonical_representation() {
    let reference = ResourceRef {
        domain: AccessDomainId::from_bytes([1; 32]),
        resource: ResourceId::from_bytes([2; 32]),
    };
    let mut expected = vec![0x82, 0x58, 0x20];
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&[0x58, 0x20]);
    expected.extend_from_slice(&[2; 32]);
    assert_eq!(reference.to_canonical_bytes(), expected);
    assert_eq!(ResourceRef::from_canonical_bytes(&expected), Ok(reference));
    for (kind, tag) in [(ResourceKind::File, 0), (ResourceKind::Directory, 1)] {
        assert_eq!(kind.to_canonical_bytes(), [tag]);
        assert_eq!(ResourceKind::from_canonical_bytes(&[tag]), Ok(kind));
    }
    assert_eq!(
        ResourceKind::from_canonical_bytes(&[2]),
        Err(DecodeError::InvalidValue)
    );
    expected[0] = 0x83;
    assert_eq!(
        ResourceRef::from_canonical_bytes(&expected),
        Err(DecodeError::UnsupportedProfile)
    );
}
