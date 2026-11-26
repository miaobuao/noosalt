//! Focused Kani symbolic proofs for L0 `protocol-core` deterministic RFC 8949 CBOR codec.
//!
//! Strictly targets bit-exact 64-bit & arbitrary-byte-stream core invariants where symbolic
//! execution provides assurance impossible with example-based tests:
//! 1. **Canonical Bijection / Anti-Malleability (`decode(b) == Ok(v) => encode(v) == b`)**:
//!    Proves no two distinct byte strings can ever decode to the same `u64`, `i64`, `bool`,
//!    byte string, `SchemaVersion`, or `BlobCompressionV1` — eliminating CBOR signature/hash
//!    malleability across all content-addressed protocol IDs.
//! 2. **Bounded Allocation & Zero-Panic Wire Parsing**:
//!    Proves arbitrary untrusted wire bytes can never panic or trigger unbounded `Vec` preallocation.

use crate::blob_compression::BlobCompressionV1;
use crate::cbor::{Decoder, Encoder, MAX_DECODE_PREALLOC_BYTES, SchemaVersion, WireValue};
use crate::ids::ObjectId;

/// Proves canonical bijection (roundtrip + anti-malleability injectivity) for `u64` and `i64`:
/// - Forward: every `u64` / `i64` encodes and decodes losslessly.
/// - Reverse (Malleability Freedom): ANY symbolic byte slice that decodes cleanly with `finish()`
///   MUST be byte-for-byte identical to re-encoding the decoded value.
#[kani::proof]
#[kani::unwind(12)]
fn cbor_unsigned_and_integer_canonical_bijection() {
    let u: u64 = kani::any();
    let mut eu = Encoder::with_capacity(16);
    eu.unsigned(u);
    let ub = eu.into_bytes();
    let mut du = Decoder::new(&ub);
    assert_eq!(du.unsigned(), Ok(u));
    assert_eq!(du.finish(), Ok(()));

    let i: i64 = kani::any();
    let mut ei = Encoder::with_capacity(16);
    ei.integer(i);
    let ib = ei.into_bytes();
    let mut di = Decoder::new(&ib);
    assert_eq!(di.integer(), Ok(i));
    assert_eq!(di.finish(), Ok(()));

    let buf: [u8; 9] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d_u = Decoder::new(slice);
    if let Ok(val) = d_u.unsigned()
        && d_u.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(16);
        re.unsigned(val);
        assert_eq!(re.into_bytes().as_slice(), slice);
    }

    let mut d_i = Decoder::new(slice);
    if let Ok(val) = d_i.integer()
        && d_i.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(16);
        re.integer(val);
        assert_eq!(re.into_bytes().as_slice(), slice);
    }
}

/// Proves canonical bijection (malleability freedom) for byte strings, `bool`, `SchemaVersion`,
/// and `BlobCompressionV1` over arbitrary symbolic wire bytes.
#[kani::proof]
#[kani::unwind(10)]
fn cbor_bytes_schema_and_codec_malleability_freedom() {
    let buf: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d_b = Decoder::new(slice);
    if let Ok(b) = d_b.boolean()
        && d_b.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(8);
        re.boolean(b);
        assert_eq!(re.into_bytes().as_slice(), slice);
    }

    let mut d_bytes = Decoder::new(slice);
    if let Ok(raw) = d_bytes.bounded_bytes(6)
        && d_bytes.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(8);
        re.bytes(&raw);
        assert_eq!(re.into_bytes().as_slice(), slice);
    }

    if let Ok(sv) = SchemaVersion::from_canonical_bytes(slice) {
        assert_eq!(sv.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(codec) = BlobCompressionV1::from_canonical_bytes(slice) {
        assert_eq!(codec.to_canonical_bytes().as_slice(), slice);
    }
}

/// Proves DoS/OOM allocation bounds on `Decoder::prealloc_capacity`, `bounded_array_len`,
/// and `bounded_array_len_max` across arbitrary symbolic lengths and untrusted byte buffers.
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
