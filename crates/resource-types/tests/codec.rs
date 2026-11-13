use resource_types::{
    CanonicalSet, FactId, FileVersionId, ObjectId, ResourceId,
    codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue},
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unsigned_rfc_vectors_and_lossless_64_bit_counts() {
    for (value, encoded) in [
        (0, "00"),
        (23, "17"),
        (24, "1818"),
        (255, "18ff"),
        (256, "190100"),
        (65535, "19ffff"),
        (65536, "1a00010000"),
        (u64::from(u32::MAX), "1affffffff"),
        (1_u64 << 32, "1b0000000100000000"),
        ((1_u64 << 53) - 1, "1b001fffffffffffff"),
        (1_u64 << 53, "1b0020000000000000"),
        (u64::MAX, "1bffffffffffffffff"),
    ] {
        let mut encoder = Encoder::default();
        encoder.unsigned(value);
        let bytes = encoder.into_bytes();
        assert_eq!(hex::encode(&bytes), encoded);
        let mut decoder = Decoder::new(&bytes);
        assert_eq!(decoder.unsigned(), Ok(value));
        assert_eq!(decoder.finish(), Ok(()));
        for end in 0..bytes.len() {
            assert_eq!(
                Decoder::new(&bytes[..end]).unsigned(),
                Err(DecodeError::Truncated)
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_rfc_vectors_and_integer_overflow() {
    for (value, encoded) in [
        (0, "00"),
        (-1, "20"),
        (-24, "37"),
        (-25, "3818"),
        (-256, "38ff"),
        (-257, "390100"),
        (i64::MIN, "3b7fffffffffffffff"),
        (i64::MAX, "1b7fffffffffffffff"),
    ] {
        let mut encoder = Encoder::default();
        encoder.integer(value);
        let bytes = encoder.into_bytes();
        assert_eq!(hex::encode(&bytes), encoded);
        assert_eq!(Decoder::new(&bytes).integer(), Ok(value));
    }
    for encoded in ["1b8000000000000000", "3b8000000000000000"] {
        assert_eq!(
            Decoder::new(&hex::decode(encoded).unwrap()).integer(),
            Err(DecodeError::IntegerOverflow)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn byte_strings_text_booleans_and_null_have_frozen_bytes() {
    let mut encoder = Encoder::default();
    encoder.array(6);
    encoder.bytes(&[0, 0xff]);
    encoder.text("\u{00e9}");
    encoder.boolean(false);
    encoder.boolean(true);
    encoder.null();
    encoder.array(0);
    let bytes = encoder.into_bytes();
    assert_eq!(hex::encode(&bytes), "864200ff62c3a9f4f5f680");
    let mut decoder = Decoder::new(&bytes);
    decoder.array(6).unwrap();
    let borrowed = decoder.bytes().unwrap();
    assert_eq!(borrowed, &[0, 0xff]);
    assert_eq!(borrowed.as_ptr(), bytes[2..].as_ptr());
    assert_eq!(decoder.text().unwrap(), "\u{00e9}");
    assert!(!decoder.boolean().unwrap());
    assert!(decoder.boolean().unwrap());
    decoder.null().unwrap();
    decoder.array(0).unwrap();
    decoder.finish().unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn non_shortest_integers_lengths_and_indefinite_forms_are_rejected() {
    for encoded in [
        "1800",
        "1817",
        "190018",
        "1a00000100",
        "1b0000000000010000",
        "1c",
        "1d",
        "1e",
        "1f",
    ] {
        assert_eq!(
            Decoder::new(&hex::decode(encoded).unwrap()).unsigned(),
            Err(DecodeError::NonCanonical),
            "{encoded}"
        );
    }
    for encoded in ["5800", "59000100", "5f40ff"] {
        assert_eq!(
            Decoder::new(&hex::decode(encoded).unwrap()).bytes(),
            Err(DecodeError::NonCanonical)
        );
    }
    for encoded in ["9800", "9fff"] {
        assert_eq!(
            Decoder::new(&hex::decode(encoded).unwrap()).array_len(),
            Err(DecodeError::NonCanonical)
        );
    }
    assert_eq!(
        Decoder::new(&[0x7f, 0xff]).text(),
        Err(DecodeError::NonCanonical)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unsupported_types_are_not_coerced_or_skipped() {
    for encoded in [
        "a0",
        "a201000101",
        "c000",
        "f7",
        "f90000",
        "fa00000000",
        "fb0000000000000000",
    ] {
        let bytes = hex::decode(encoded).unwrap();
        assert_eq!(
            Decoder::new(&bytes).unsigned(),
            Err(DecodeError::UnexpectedType)
        );
        assert_eq!(
            Decoder::new(&bytes).array_len(),
            Err(DecodeError::UnexpectedType)
        );
    }
    assert_eq!(
        Decoder::new(&[0x00]).boolean(),
        Err(DecodeError::UnexpectedType)
    );
    assert_eq!(
        Decoder::new(&[0xf4]).null(),
        Err(DecodeError::UnexpectedType)
    );
    assert_eq!(
        Decoder::new(&[0x41, 0xff]).text(),
        Err(DecodeError::UnexpectedType)
    );
    assert_eq!(
        Decoder::new(&[0x61, 0xff]).text(),
        Err(DecodeError::InvalidUtf8)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn declared_lengths_do_not_allocate_or_wrap() {
    let bytes = hex::decode("5bffffffffffffffff").unwrap();
    assert!(matches!(
        Decoder::new(&bytes).bytes(),
        Err(DecodeError::Truncated | DecodeError::IntegerOverflow)
    ));
    assert_eq!(
        CanonicalSet::<ObjectId>::from_canonical_bytes(&hex::decode("9bffffffffffffffff").unwrap()),
        Err(DecodeError::Truncated)
    );
    assert_eq!(
        ObjectId::from_canonical_bytes(&[0x41, 0]),
        Err(DecodeError::InvalidValue)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unknown_versions_shapes_and_trailing_bytes_fail_closed() {
    assert_eq!(SchemaVersion.to_canonical_bytes(), [1]);
    for version in [0, 2, 23, 24, u64::MAX] {
        let mut encoder = Encoder::default();
        encoder.unsigned(version);
        assert_eq!(
            SchemaVersion::from_canonical_bytes(&encoder.into_bytes()),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    assert_eq!(
        SchemaVersion::from_canonical_bytes(&[1, 0]),
        Err(DecodeError::TrailingData)
    );
    assert_eq!(
        Decoder::new(&[0x82]).array(1),
        Err(DecodeError::UnsupportedProfile)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn canonical_sets_normalize_local_values_but_reject_noncanonical_input() {
    let low = ObjectId::from_bytes([0; 32]);
    let high = ObjectId::from_bytes([0xff; 32]);
    let set = CanonicalSet::new(vec![high, low, high]);
    assert_eq!(set.as_slice(), &[low, high]);
    let bytes = set.to_canonical_bytes();
    assert_eq!(CanonicalSet::from_canonical_bytes(&bytes), Ok(set));

    for members in [[high, low], [low, low]] {
        let mut encoder = Encoder::default();
        encoder.array(2);
        for member in members {
            member.encode(&mut encoder);
        }
        assert_eq!(
            CanonicalSet::<ObjectId>::from_canonical_bytes(&encoder.into_bytes()),
            Err(DecodeError::NonCanonical)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fact_and_version_ids_keep_explicit_conversions() {
    let object = ObjectId::from_bytes([0x12; 32]);
    let fact = FactId::from_object_id(object);
    let version = FileVersionId::from_fact_id(fact);
    assert_eq!(fact.object_id(), object);
    assert_eq!(version.fact_id(), fact);
    assert_eq!(
        FactId::from_canonical_bytes(&fact.to_canonical_bytes()),
        Ok(fact)
    );
    assert_eq!(
        FileVersionId::from_canonical_bytes(&version.to_canonical_bytes()),
        Ok(version)
    );
    assert_eq!(
        ResourceId::from_canonical_bytes(&[0x80]),
        Err(DecodeError::UnexpectedType)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exhaustive_two_byte_inputs_only_accept_canonical_unsigned_forms() {
    for first in 0_u8..=255 {
        for second in 0_u8..=255 {
            let bytes = [first, second];
            let mut decoder = Decoder::new(&bytes);
            if let Ok(value) = decoder.unsigned()
                && decoder.finish().is_ok()
            {
                let mut encoder = Encoder::default();
                encoder.unsigned(value);
                assert_eq!(encoder.into_bytes(), bytes);
            }
        }
    }
}
