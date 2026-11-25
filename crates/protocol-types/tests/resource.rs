use protocol_types::codec::{DecodeError, Encoder, WireValue};
use protocol_types::{
    AccessDomainId, DomainVisibility, EntryName, GroupId, InvalidEntryName, ResourceId,
    ResourceKind, ResourceRef, ResourceWritePolicy, StorageEpoch,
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
    for (kind, tag) in [
        (ResourceKind::File, 0),
        (ResourceKind::Directory, 1),
        (ResourceKind::AppendLog, 2),
    ] {
        assert_eq!(kind.to_canonical_bytes(), [tag]);
        assert_eq!(ResourceKind::from_canonical_bytes(&[tag]), Ok(kind));
    }
    assert_eq!(
        ResourceKind::from_canonical_bytes(&[3]),
        Err(DecodeError::InvalidValue)
    );
    expected[0] = 0x83;
    assert_eq!(
        ResourceRef::from_canonical_bytes(&expected),
        Err(DecodeError::UnsupportedProfile)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_write_policies_have_one_canonical_representation() {
    assert_eq!(
        ResourceWritePolicy::default(),
        ResourceWritePolicy::DomainEditors
    );
    for (policy, tag) in [
        (ResourceWritePolicy::ManagersOnly, 0),
        (ResourceWritePolicy::AuthorOnly, 1),
        (ResourceWritePolicy::DomainEditors, 2),
    ] {
        assert_eq!(policy.to_canonical_bytes(), [tag]);
        assert_eq!(
            ResourceWritePolicy::from_canonical_bytes(&[tag]),
            Ok(policy)
        );
    }
    assert_eq!(
        ResourceWritePolicy::from_canonical_bytes(&[3]),
        Err(DecodeError::UnsupportedProfile)
    );
    let group_id = GroupId::from_bytes([7; 32]);
    let group_policy = ResourceWritePolicy::Group(group_id);
    let mut expected_group = vec![0x82, 0x03, 0x58, 0x20];
    expected_group.extend_from_slice(&[7; 32]);
    assert_eq!(group_policy.to_canonical_bytes(), expected_group);
    assert_eq!(
        ResourceWritePolicy::from_canonical_bytes(&expected_group),
        Ok(group_policy)
    );
    expected_group[1] = 0x02;
    assert_eq!(
        ResourceWritePolicy::from_canonical_bytes(&expected_group),
        Err(DecodeError::UnsupportedProfile)
    );
    assert_eq!(
        ResourceWritePolicy::from_canonical_bytes(&[0x18, 0]),
        Err(DecodeError::NonCanonical)
    );
    assert_eq!(
        DomainVisibility::default(),
        DomainVisibility::PrivateEncrypted
    );
    for (vis, tag) in [
        (DomainVisibility::PrivateEncrypted, 0),
        (DomainVisibility::PublicRead, 1),
    ] {
        assert_eq!(vis.to_canonical_bytes(), [tag]);
        assert_eq!(DomainVisibility::from_canonical_bytes(&[tag]), Ok(vis));
    }
    assert_eq!(
        DomainVisibility::from_canonical_bytes(&[2]),
        Err(DecodeError::UnsupportedProfile)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn storage_epoch_canonical_representation_and_utc_day_mapping() {
    for value in [0_u32, 1, 20_000, u32::MAX] {
        let epoch = StorageEpoch::new(value);
        assert_eq!(epoch.as_u32(), value);
        let bytes = epoch.to_canonical_bytes();
        assert_eq!(StorageEpoch::from_canonical_bytes(&bytes), Ok(epoch));
    }
    let mut encoder = Encoder::default();
    encoder.unsigned(u64::from(u32::MAX) + 1);
    let overflow = encoder.into_bytes();
    assert_eq!(
        StorageEpoch::from_canonical_bytes(&overflow),
        Err(DecodeError::IntegerOverflow)
    );
    assert_eq!(
        StorageEpoch::from_unix_ms_utc_day(0),
        Some(StorageEpoch::new(0))
    );
    assert_eq!(
        StorageEpoch::from_unix_ms_utc_day(StorageEpoch::UTC_DAY_MS - 1),
        Some(StorageEpoch::new(0))
    );
    assert_eq!(
        StorageEpoch::from_unix_ms_utc_day(StorageEpoch::UTC_DAY_MS),
        Some(StorageEpoch::new(1))
    );
    let max_valid_ms =
        u64::from(u32::MAX) * StorageEpoch::UTC_DAY_MS + (StorageEpoch::UTC_DAY_MS - 1);
    assert_eq!(
        StorageEpoch::from_unix_ms_utc_day(max_valid_ms),
        Some(StorageEpoch::new(u32::MAX))
    );
    assert_eq!(StorageEpoch::from_unix_ms_utc_day(max_valid_ms + 1), None);
}
