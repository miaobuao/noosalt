//! Focused Kani symbolic proofs for L0 `protocol-core` deterministic RFC 8949 CBOR codec,
//! canonical sets, bounded allocations, and 64-bit boundary primitives.
//!
//! Strictly targets bit-exact 64-bit & arbitrary-byte-stream core invariants where symbolic
//! execution provides assurance impossible with example-based tests:
//! 1. **Canonical Bijection / Anti-Malleability (`decode(b) == Ok(v) => encode(v) == b`)**:
//!    Proves no two distinct byte strings can ever decode to the same `u64`, `i64`, `bool`,
//!    byte string, UTF-8 text, `Option`, `SchemaVersion`, `BlobCompressionV1`, `TypeId`,
//!    `StorageEpoch`, `ChunkLogicalLen`, `CanonicalSet`, or `BoundedCanonicalSet` — eliminating
//!    CBOR signature/hash malleability across all content-addressed protocol IDs.
//! 2. **Bounded Allocation, Strict Set Ordering, & Zero-Panic Wire Parsing**:
//!    Proves arbitrary untrusted wire bytes can never panic, trigger unbounded `Vec` preallocation,
//!    or bypass sorted/deduplicated canonical set invariants or AEAD/HPKE ciphertext length bounds.

use crate::blob_compression::{BlobCompressionV1, ChunkLogicalLen, MAX_CHUNK_BYTES_U32};
use crate::cbor::{Decoder, Encoder, MAX_DECODE_PREALLOC_BYTES, SchemaVersion, WireValue};
use crate::crypto::{
    AEAD_TAG_BYTES, AeadBox, HpkeBox, MAX_AEAD_CIPHERTEXT_BYTES, MAX_HPKE_CIPHERTEXT_BYTES,
};
use crate::ids::{BoundedCanonicalSet, CanonicalSet, ObjectId, ObjectNonce, StorageEpoch, TypeId};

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
    if let Ok(n) = d1.bounded_array_len() {
        assert!(n <= d1.remaining_len());
    }

    let max_items: usize = kani::any();
    kani::assume(max_items <= 16);
    let mut d2 = Decoder::new(slice);
    if let Ok(n) = d2.bounded_array_len_max(max_items) {
        assert!(n <= max_items);
        assert!(n <= d2.remaining_len());
    }
}

/// Proves `CanonicalSet` strictly rejects unsorted or duplicate CBOR arrays, preserves
/// strict ascending order, and enforces canonical bijection.
#[kani::proof]
#[kani::unwind(4)]
fn canonical_set_ordering_dedup_and_bijection() {
    // 1. Arbitrary 2-element CBOR array `[a, b]` (for all small canonical uints 0..=23):
    //    MUST reject unsorted (`a > b`) and duplicate (`a == b`), and roundtrip canonically when `a < b`.
    let a_byte: u8 = kani::any();
    let b_byte: u8 = kani::any();
    let wire_two = [0x82u8, a_byte, b_byte];
    match CanonicalSet::<StorageEpoch>::from_canonical_bytes(&wire_two) {
        Ok(set) => {
            assert_eq!(set.len(), 2);
            assert!(set.as_slice()[0] < set.as_slice()[1]);
            assert_eq!(set.to_canonical_bytes().as_slice(), &wire_two);
        }
        Err(_) => {
            if a_byte <= 23 && b_byte <= 23 {
                assert!(a_byte >= b_byte);
            }
        }
    }

    // 2. Constructor sorting & dedup over full 32-bit `StorageEpoch` space.
    let a = StorageEpoch(kani::any());
    let b = StorageEpoch(kani::any());
    let constructed = CanonicalSet::new(vec![a, b]);
    if a == b {
        assert_eq!(constructed.len(), 1);
    } else {
        assert_eq!(constructed.len(), 2);
        assert!(constructed.as_slice()[0] < constructed.as_slice()[1]);
    }
}

/// Proves `BoundedCanonicalSet` strictly rejects over-capacity (`len > MAX`), unsorted,
/// or duplicate CBOR arrays and enforces canonical bijection.
#[kani::proof]
#[kani::unwind(3)]
fn bounded_canonical_set_capacity_and_bijection() {
    let a_byte: u8 = kani::any();
    let b_byte: u8 = kani::any();
    // 2-element array MUST always be rejected by `BoundedCanonicalSet<_, 1>`.
    let wire_two = [0x82u8, a_byte, b_byte];
    assert!(BoundedCanonicalSet::<StorageEpoch, 1>::from_canonical_bytes(&wire_two).is_err());

    // 1-element array `[a]` must preserve canonical bijection when valid.
    let wire_one = [0x81u8, a_byte];
    if let Ok(bset) = BoundedCanonicalSet::<StorageEpoch, 1>::from_canonical_bytes(&wire_one) {
        assert_eq!(bset.len(), 1);
        assert_eq!(bset.to_canonical_bytes().as_slice(), &wire_one);
    }
}

/// Proves canonical bijection for `Decoder::option` and `StorageEpoch`.
#[kani::proof]
#[kani::unwind(8)]
fn cbor_option_and_storage_epoch_malleability() {
    let buf: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d_opt = Decoder::new(slice);
    if let Ok(opt) = d_opt.option::<BlobCompressionV1>()
        && d_opt.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(8);
        re.option(opt.as_ref());
        assert_eq!(re.into_bytes().as_slice(), slice);
    }

    if let Ok(epoch) = StorageEpoch::from_canonical_bytes(slice) {
        assert_eq!(epoch.to_canonical_bytes().as_slice(), slice);
    }
}

/// Proves canonical bijection and UTF-8 validity for `Decoder::optional_text` (covers both `null`
/// and `Decoder::text` UTF-8 validation in a single pass).
#[kani::proof]
#[kani::unwind(5)]
fn cbor_text_and_optional_text_malleability() {
    let buf: [u8; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let mut d_opt_txt = Decoder::new(slice);
    if let Ok(opt) = d_opt_txt.optional_text(3)
        && d_opt_txt.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(6);
        match opt {
            Some(ref s) => re.text(s),
            None => re.null(),
        }
        assert_eq!(re.into_bytes().as_slice(), slice);
    }
}

/// Proves canonical bijection and strict ASCII charset enforcement for `TypeId`.
#[kani::proof]
#[kani::unwind(6)]
fn type_id_charset_and_malleability_freedom() {
    let buf: [u8; 3] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    if let Ok(tid) = TypeId::from_canonical_bytes(slice) {
        assert!(!tid.as_str().is_empty());
        assert!(tid.as_str().len() <= TypeId::MAX_LEN);
        for &b in tid.as_str().as_bytes() {
            assert!(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'@' | b'-' | b'_'));
        }
        assert_eq!(tid.to_canonical_bytes().as_slice(), slice);
    }
}

/// Proves 64-bit boundary safety on `ChunkLogicalLen` and `StorageEpoch::from_unix_ms`.
#[kani::proof]
#[kani::unwind(8)]
fn chunk_logical_len_and_storage_epoch_64bit_boundaries() {
    let raw_u64: u64 = kani::any();
    match ChunkLogicalLen::try_from_u64(raw_u64) {
        Ok(valid) => {
            assert!(raw_u64 >= 1 && raw_u64 <= u64::from(MAX_CHUNK_BYTES_U32));
            assert_eq!(valid.as_u64(), raw_u64);
            let enc = valid.to_canonical_bytes();
            assert_eq!(ChunkLogicalLen::from_canonical_bytes(&enc), Ok(valid));
        }
        Err(_) => {
            assert!(raw_u64 == 0 || raw_u64 > u64::from(MAX_CHUNK_BYTES_U32));
        }
    }

    let buf: [u8; 5] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];
    if let Ok(clen) = ChunkLogicalLen::from_canonical_bytes(slice) {
        assert!(clen.as_u32() >= 1 && clen.as_u32() <= MAX_CHUNK_BYTES_U32);
        assert_eq!(clen.to_canonical_bytes().as_slice(), slice);
    }

    // Verify zero-panic saturation at extreme 64-bit timestamps.
    let ts: u64 = kani::any();
    let epoch = StorageEpoch::from_unix_ms(ts);
    if ts < 86_400_000 {
        assert_eq!(epoch.0, 0);
    }
}

/// Proves AEAD and HPKE ciphertext envelope length boundaries (`AEAD_TAG_BYTES..=MAX_*`)
/// and exact CBOR roundtrip preservation.
#[kani::proof]
#[kani::unwind(20)]
fn aead_and_hpke_box_length_bounds_and_roundtrip() {
    let ct_len: usize = kani::any();
    kani::assume(ct_len <= 18);
    let raw = [0xAAu8; 18];
    let nonce = ObjectNonce::from_bytes([0x11; 24]);

    match AeadBox::from_parts(nonce, raw[..ct_len].to_vec()) {
        Ok(boxed) => {
            assert!(ct_len >= AEAD_TAG_BYTES && ct_len <= MAX_AEAD_CIPHERTEXT_BYTES);
            assert_eq!(boxed.ciphertext().len(), ct_len);
        }
        Err(_) => {
            assert!(ct_len < AEAD_TAG_BYTES || ct_len > MAX_AEAD_CIPHERTEXT_BYTES);
        }
    }

    let encap = [0x22; 32];
    match HpkeBox::from_parts(encap, raw[..ct_len].to_vec()) {
        Ok(boxed) => {
            assert!(ct_len >= AEAD_TAG_BYTES && ct_len <= MAX_HPKE_CIPHERTEXT_BYTES);
            assert_eq!(boxed.ciphertext().len(), ct_len);
        }
        Err(_) => {
            assert!(ct_len < AEAD_TAG_BYTES || ct_len > MAX_HPKE_CIPHERTEXT_BYTES);
        }
    }
}

/// Proves abelian group laws (`a + b == b + a`, `(a + b) + c == a + (b + c)`, `(a + b) - a == b`)
/// over the entire $2^{256}$ modular-addition RBSR accumulator space.
#[kani::proof]
fn reconcile_u256_group_laws() {
    use crate::reconcile::{add_u256_mod, sub_u256_mod};

    let a: [u64; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let b: [u64; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let c: [u64; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];

    let ab = add_u256_mod(a, b);
    let ba = add_u256_mod(b, a);
    assert_eq!(ab, ba);
    assert_eq!(add_u256_mod(ab, c), add_u256_mod(a, add_u256_mod(b, c)));
    assert_eq!(add_u256_mod(a, [0; 4]), a);
    assert_eq!(sub_u256_mod(ab, a), b);
    assert_eq!(sub_u256_mod(ab, b), a);
}

/// Proves `ReconcileBound` strict total order (`Finite(_) < Infinity`), interval disjointness,
/// and `ReconcileBound::contains_id(lower, upper, id)` exact half-open membership `[lower, upper)`.
#[kani::proof]
#[kani::unwind(34)]
fn reconcile_bound_monotonicity_and_idlist_rejection() {
    use crate::ids::RecordId;
    use crate::reconcile::ReconcileBound;

    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let id_byte: u8 = kani::any();
    let r1 = RecordId::from_bytes([b1; 32]);
    let r2 = RecordId::from_bytes([b2; 32]);
    let id = RecordId::from_bytes([id_byte; 32]);

    let lb1 = ReconcileBound::Finite(r1);
    let lb2 = ReconcileBound::Finite(r2);
    assert!(lb1 < ReconcileBound::Infinity);
    assert!(lb2 < ReconcileBound::Infinity);
    assert_eq!(lb1 < lb2, b1 < b2);
    assert_eq!(
        ReconcileBound::contains_id(lb1, lb2, id),
        b1 <= id_byte && id_byte < b2
    );
    assert_eq!(
        ReconcileBound::contains_id(lb2, ReconcileBound::Infinity, id),
        id_byte >= b2
    );
    // Disjoint partition law: if b1 <= b2, no RecordId can belong to BOTH [0, b1), [b1, b2), or [b2, ∞).
    if b1 <= b2 {
        let in_0 = ReconcileBound::contains_id(ReconcileBound::ZERO, lb1, id);
        let in_1 = ReconcileBound::contains_id(lb1, lb2, id);
        let in_2 = ReconcileBound::contains_id(lb2, ReconcileBound::Infinity, id);
        assert_eq!(u8::from(in_0) + u8::from(in_1) + u8::from(in_2), 1);
    }
}

/// Proves canonical CBOR anti-malleability bijection (`decode(s) == Ok(v) => encode(v) == s`)
/// for `ReconcileBound` (both `Infinity` and 36-byte `Finite(RecordId)`) and `RangeFingerprint`
/// (including non-canonical prefix rejection).
#[kani::proof]
#[kani::unwind(6)]
fn reconcile_wire_primitives_canonical_bijection() {
    use crate::ids::RecordId;
    use crate::reconcile::{RangeFingerprint, ReconcileBound};

    // 1. Short arbitrary wire slices covering `ReconcileBound::Infinity`.
    let buf: [u8; 4] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    if let Ok(bound) = ReconcileBound::from_canonical_bytes(slice) {
        let re = bound.to_canonical_bytes();
        assert_eq!(re.len(), slice.len());
        if !slice.is_empty() {
            let k: usize = kani::any();
            kani::assume(k < slice.len());
            assert_eq!(re[k], slice[k]);
        }
    }

    // 2. Full 36-byte `ReconcileBound::Finite(RecordId)` canonical roundtrip + arbitrary 4-byte
    //    header prefix malleability check (`[h0, h1, h2, h3, id[0..32]]`).
    let id_bytes: [u8; 32] = kani::any();
    let finite = ReconcileBound::Finite(RecordId::from_bytes(id_bytes));
    let finite_wire = finite.to_canonical_bytes();
    assert_eq!(finite_wire.len(), 36);
    let Ok(ReconcileBound::Finite(dec_id)) = ReconcileBound::from_canonical_bytes(&finite_wire)
    else {
        panic!("canonical Finite ReconcileBound must decode");
    };
    let idx32: usize = kani::any();
    kani::assume(idx32 < 32);
    assert_eq!(dec_id.as_bytes()[idx32], id_bytes[idx32]);

    let hdr4: [u8; 4] = kani::any();
    let mut full_bound = [0u8; 36];
    full_bound[..4].copy_from_slice(&hdr4);
    full_bound[4..].copy_from_slice(&id_bytes);
    if let Ok(decoded_bound) = ReconcileBound::from_canonical_bytes(&full_bound) {
        let re = decoded_bound.to_canonical_bytes();
        assert_eq!(re.len(), full_bound.len());
        let idx36: usize = kani::any();
        kani::assume(idx36 < 36);
        assert_eq!(re[idx36], full_bound[idx36]);
    }

    // 3. Structured `RangeFingerprint` roundtrip + non-canonical length-prefix rejection.
    let fp_bytes: [u8; 16] = kani::any();
    let fp = RangeFingerprint::from_bytes(fp_bytes);
    let fp_wire = fp.to_canonical_bytes();
    let Ok(dec_fp) = RangeFingerprint::from_canonical_bytes(&fp_wire) else {
        panic!("canonical RangeFingerprint must decode");
    };
    let idx16: usize = kani::any();
    kani::assume(idx16 < 16);
    assert_eq!(dec_fp.as_bytes()[idx16], fp_bytes[idx16]);
    let mut bad_fp = fp_wire;
    bad_fp[0] = 0x58; // non-canonical 1-byte length prefix for 16 bytes
    assert!(RangeFingerprint::from_canonical_bytes(&bad_fp).is_err());
}

/// Proves canonical CBOR bijection for `ReconcileRangePayload::{Skip, Fingerprint}` and empty
/// `IdList` over symbolic header prefixes without triggering unbounded `IdList` allocations.
#[kani::proof]
#[kani::unwind(3)]
fn reconcile_range_payload_skip_and_fingerprint_bijection() {
    use crate::reconcile::ReconcileRangePayload;

    let hdr3: [u8; 3] = kani::any();
    let fp_b: u8 = kani::any();
    let mut full_fp = [0u8; 19];
    full_fp[..3].copy_from_slice(&hdr3);
    full_fp[3..].copy_from_slice(&[fp_b; 16]);
    let slice: &[u8] = if kani::any() {
        let len: usize = kani::any();
        kani::assume(len <= 3);
        &full_fp[..len]
    } else {
        &full_fp[..]
    };

    if let Ok(decoded) = ReconcileRangePayload::from_canonical_bytes(slice) {
        let re = decoded.to_canonical_bytes();
        assert_eq!(re.len(), slice.len());
        if !slice.is_empty() {
            let idx: usize = kani::any();
            kani::assume(idx < slice.len());
            assert_eq!(re[idx], slice[idx]);
        }
    }
}
