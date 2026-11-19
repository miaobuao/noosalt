use protocol_types::ObjectId;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn stored_object_hash_vectors() {
    for (input, expected) in [
        (
            "80",
            "21d576f6bb418fb3d22f30e881ba04e5149448659666b93f5aec692e7acb70dd",
        ),
        (
            "82014100",
            "040fe0f2199443d93526826fa34fb78786e61036b98610c4063056ab0d6fecdc",
        ),
        (
            "864200ff62c3a9f4f5f680",
            "713dfa24ac84a219e8cee781486e5deff875423b02e4acdf05e92b909e89f8e3",
        ),
    ] {
        let bytes = hex::decode(input).unwrap();
        assert_eq!(
            hex::encode(ObjectId::for_stored_object(&bytes).as_bytes()),
            expected
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn storage_identity_binds_exact_bytes_and_object_domain() {
    let original = [0x82, 0x01, 0x41, 0x00];
    let changed = [0x82, 0x01, 0x41, 0x01];
    let object = ObjectId::for_stored_object(&original);
    assert_eq!(object, ObjectId::for_stored_object(&original));
    assert_ne!(object, ObjectId::for_stored_object(&changed));
    assert_ne!(object.as_bytes(), blake3::hash(&original).as_bytes());
    assert_ne!(object, ObjectId::for_stored_object(&original[..3]));
}
