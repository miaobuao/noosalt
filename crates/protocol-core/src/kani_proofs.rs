//! Bounded Kani symbolic proofs for L0 `protocol-core` deterministic CBOR & typed codec primitives.

use crate::blob_compression::{BlobCompressionV1, MAX_CHUNK_BYTES};
use crate::cbor::{Decoder, Encoder, MAX_DECODE_PREALLOC_BYTES, SchemaVersion, WireValue};
use crate::ids::{CanonicalSet, ObjectId};

#[kani::proof]
#[kani::unwind(12)]
fn codec_unsigned_roundtrip() {
    let value: u64 = kani::any();
    let mut encoder = Encoder::default();
    encoder.unsigned(value);
    let bytes = encoder.into_bytes();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(decoder.unsigned(), Ok(value));
    assert_eq!(decoder.finish(), Ok(()));
}

#[kani::proof]
#[kani::unwind(12)]
fn codec_integer_roundtrip() {
    let value: i64 = kani::any();
    let mut encoder = Encoder::default();
    encoder.integer(value);
    let bytes = encoder.into_bytes();
    let mut decoder = Decoder::new(&bytes);
    assert_eq!(decoder.integer(), Ok(value));
    assert_eq!(decoder.finish(), Ok(()));
}

#[kani::proof]
#[kani::unwind(12)]
fn codec_decode_bounded_arbitrary_no_panic() {
    let buf: [u8; 9] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d1 = Decoder::new(slice);
    let _ = d1.unsigned().is_ok();
    let mut d2 = Decoder::new(slice);
    let _ = d2.integer().is_ok();
    let mut d3 = Decoder::new(slice);
    let _ = d3.boolean().is_ok();
    let mut d4 = Decoder::new(slice);
    let _ = SchemaVersion::decode(&mut d4).is_ok();
}

#[kani::proof]
#[kani::unwind(12)]
fn decoder_bounded_array_len_and_prealloc_invariants() {
    let declared: usize = kani::any();
    let cap_u8 = Decoder::prealloc_capacity::<u8>(declared);
    assert!(cap_u8 <= declared);
    assert!(cap_u8 <= MAX_DECODE_PREALLOC_BYTES);

    let cap_id = Decoder::prealloc_capacity::<ObjectId>(declared);
    assert!(cap_id <= declared);
    assert!(
        cap_id
            .checked_mul(std::mem::size_of::<ObjectId>())
            .is_some_and(|bytes| bytes <= MAX_DECODE_PREALLOC_BYTES)
    );

    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d1 = Decoder::new(slice);
    if let Ok(count) = d1.bounded_array_len() {
        assert!(count <= d1.remaining_len());
    }

    let max_items: usize = kani::any();
    let mut d2 = Decoder::new(slice);
    if let Ok(count) = d2.bounded_array_len_max(max_items) {
        assert!(count <= max_items);
        assert!(count <= d2.remaining_len());
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn blob_compression_v1_roundtrip_and_unknown_tag_fail_closed() {
    let raw_tag: u64 = kani::any();
    let mut enc = Encoder::default();
    enc.unsigned(raw_tag);
    let wire = enc.into_bytes();
    let decoded = BlobCompressionV1::from_canonical_bytes(&wire);
    if raw_tag <= 1 {
        assert!(decoded.is_ok());
        if let Ok(codec) = decoded {
            assert_eq!(codec.to_canonical_bytes(), wire);
        }
    } else {
        assert!(decoded.is_err());
    }

    let buf: [u8; 9] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let _ = BlobCompressionV1::from_canonical_bytes(&buf[..len]).is_ok();
}

#[kani::proof]
#[kani::unwind(12)]
fn formal_bounded_retained_refs_and_chunk_cbor_no_panic() {
    const MAX_RETAINED_REFS_PER_RECORD: usize = 64;

    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d_set = Decoder::new(slice);
    if let Ok(set) = CanonicalSet::<ObjectId>::decode(&mut d_set) {
        let items = set.as_slice();
        if items.len() >= 2 {
            assert!(items[0] < items[1]);
        }
    }

    let mut d_frame = Decoder::new(slice);
    if let Ok(count) = d_frame.bounded_array_len_max(MAX_RETAINED_REFS_PER_RECORD) {
        assert!(count <= MAX_RETAINED_REFS_PER_RECORD);
        assert!(count <= d_frame.remaining_len());
    }

    let mut d_chunk = Decoder::new(slice);
    if SchemaVersion::decode(&mut d_chunk).is_ok()
        && let Ok(encoded_len) = d_chunk.unsigned()
        && let Ok(logical_len) = d_chunk.unsigned()
        && let Ok(codec) = BlobCompressionV1::decode(&mut d_chunk)
    {
        let valid = encoded_len.checked_add(16).is_some()
            && logical_len >= 1
            && logical_len <= MAX_CHUNK_BYTES as u64
            && (codec != BlobCompressionV1::None || encoded_len == logical_len);
        if valid {
            assert!(logical_len >= 1 && logical_len <= MAX_CHUNK_BYTES as u64);
            assert!(encoded_len <= u64::MAX - 16);
        }
    }
}
