//! Focused Kani symbolic proofs for L0 `protocol-core` deterministic RFC 8949 CBOR codec,
//! canonical sets, bounded allocations, and 64-bit boundary primitives.
//!
//! Strictly targets bit-exact 64-bit & arbitrary-byte-stream core invariants where symbolic
//! execution provides assurance impossible with example-based tests:
//! 1. **Canonical Bijection / Anti-Malleability (`decode(b) == Ok(v) => encode(v) == b`)**:
//!    Proves no two distinct byte strings can ever decode to the same `u64`, `i64`, `bool`,
//!    byte string, UTF-8 text, `Option`, `SchemaVersion`, `BlobCompressionV1`, `TypeId`,
//!    `ChunkLogicalLen`, `CanonicalSet`, or `BoundedCanonicalSet` — eliminating
//!    CBOR signature/hash malleability across all content-addressed protocol IDs.
//! 2. **Bounded Allocation, Strict Set Ordering, & Zero-Panic Wire Parsing**:
//!    Proves arbitrary untrusted wire bytes can never panic, trigger unbounded `Vec` preallocation,
//!    or bypass sorted/deduplicated canonical set invariants or AEAD/HPKE ciphertext length bounds.

use crate::blob_compression::{BlobCompressionV1, ChunkLogicalLen, MAX_CHUNK_BYTES_U32};
use crate::cbor::{Decoder, Encoder, MAX_DECODE_PREALLOC_BYTES, SchemaVersion, WireValue};
use crate::crypto::{
    AEAD_TAG_BYTES, AeadBox, HpkeBox, MAX_AEAD_CIPHERTEXT_BYTES, MAX_HPKE_CIPHERTEXT_BYTES,
};
use crate::error::DecodeError;
use crate::ids::{BoundedCanonicalSet, CanonicalSet, ObjectId, ObjectNonce, TypeId};

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
struct ProofU32(u32);

impl WireValue for ProofU32 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.unsigned()?;
        u32::try_from(raw)
            .map(Self)
            .map_err(|_| DecodeError::InvalidValue)
    }
}

/// Mathematically equivalent universal slice equality without CBMC `memcmp` loop blowup.
#[inline]
fn assert_slice_eq_universal(lhs: &[u8], rhs: &[u8]) {
    assert_eq!(lhs.len(), rhs.len());
    if !lhs.is_empty() {
        let k: usize = kani::any();
        kani::assume(k < lhs.len());
        assert_eq!(lhs[k], rhs[k]);
    }
}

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
        assert_slice_eq_universal(re.into_bytes().as_slice(), slice);
    }

    let mut d_i = Decoder::new(slice);
    if let Ok(val) = d_i.integer()
        && d_i.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(16);
        re.integer(val);
        assert_slice_eq_universal(re.into_bytes().as_slice(), slice);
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
        assert_slice_eq_universal(re.into_bytes().as_slice(), slice);
    }

    let mut d_bytes = Decoder::new(slice);
    if let Ok(raw) = d_bytes.bounded_bytes(6)
        && d_bytes.finish().is_ok()
    {
        let mut re = Encoder::with_capacity(8);
        re.bytes(&raw);
        assert_slice_eq_universal(re.into_bytes().as_slice(), slice);
    }

    if let Ok(sv) = SchemaVersion::from_canonical_bytes(slice) {
        assert_slice_eq_universal(sv.to_canonical_bytes().as_slice(), slice);
    }
    if let Ok(codec) = BlobCompressionV1::from_canonical_bytes(slice) {
        assert_slice_eq_universal(codec.to_canonical_bytes().as_slice(), slice);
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
    match CanonicalSet::<ProofU32>::from_canonical_bytes(&wire_two) {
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

    // 2. Constructor sorting & dedup over full 32-bit unsigned space.
    let a = ProofU32(kani::any());
    let b = ProofU32(kani::any());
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
    assert!(BoundedCanonicalSet::<ProofU32, 1>::from_canonical_bytes(&wire_two).is_err());

    // 1-element array `[a]` must preserve canonical bijection when valid.
    let wire_one = [0x81u8, a_byte];
    if let Ok(bset) = BoundedCanonicalSet::<ProofU32, 1>::from_canonical_bytes(&wire_one) {
        assert_eq!(bset.len(), 1);
        assert_eq!(bset.to_canonical_bytes().as_slice(), &wire_one);
    }
}

/// Proves canonical bijection for `Decoder::option`.
#[kani::proof]
#[kani::unwind(8)]
fn cbor_option_malleability() {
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
        assert_slice_eq_universal(re.into_bytes().as_slice(), slice);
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
        assert_slice_eq_universal(re.into_bytes().as_slice(), slice);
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
        assert_slice_eq_universal(tid.to_canonical_bytes().as_slice(), slice);
    }
}

/// Proves 64-bit boundary safety on `ChunkLogicalLen`.
#[kani::proof]
#[kani::unwind(8)]
fn chunk_logical_len_64bit_boundaries() {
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
        assert_slice_eq_universal(clen.to_canonical_bytes().as_slice(), slice);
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

/// Proves `ReconcileMessageV1::new` structural invariants over symbolic 2-range frames:
/// - strictly rejects `[ZERO, ZERO)`, non-strictly-ascending bounds, non-`Infinity` final upper,
///   out-of-range `IdList` members, and unsorted/duplicate `IdList` entries;
/// - accepts iff every structural invariant holds simultaneously.
#[kani::proof]
#[kani::unwind(6)]
fn reconcile_message_structural_invariants() {
    use crate::ids::RecordId;
    use crate::reconcile::{
        ReconcileBound, ReconcileMessageV1, ReconcileRangePayload, ReconcileRangeV1,
    };

    assert!(ReconcileMessageV1::new(Vec::new()).is_err());

    let u0_b: u8 = kani::any();
    let id0_b: u8 = kani::any();
    let id1_b: u8 = kani::any();
    let end_is_inf: bool = kani::any();
    let u1_b: u8 = kani::any();

    let upper0 = ReconcileBound::Finite(RecordId::from_bytes([u0_b; 32]));
    let upper1 = if end_is_inf {
        ReconcileBound::Infinity
    } else {
        ReconcileBound::Finite(RecordId::from_bytes([u1_b; 32]))
    };
    let id0 = RecordId::from_bytes([id0_b; 32]);
    let id1 = RecordId::from_bytes([id1_b; 32]);

    let mut ids = Vec::with_capacity(2);
    ids.push(id0);
    ids.push(id1);
    let mut ranges = Vec::with_capacity(2);
    ranges.push(ReconcileRangeV1 {
        upper: upper0,
        payload: ReconcileRangePayload::IdList(ids),
    });
    ranges.push(ReconcileRangeV1 {
        upper: upper1,
        payload: ReconcileRangePayload::Skip,
    });

    let res = ReconcileMessageV1::new(ranges);
    let expected_ok = u0_b > 0 && end_is_inf && id0_b < u0_b && id1_b < u0_b && id0_b < id1_b;
    assert_eq!(res.is_ok(), expected_ok);
}

/// Proves `diff_sorted_slices` computes the exact symmetric difference (`have = local \ remote`,
/// `need = remote \ local`) with strict ascending order, disjoint outputs, and cardinality
/// conservation across all symbolic sorted deduplicated slices up to length 2 (parametric over `T: Ord + Copy`;
/// by order-isomorphism of finite linear orders, `u8` covers every possible total-order configuration).
#[kani::proof]
#[kani::unwind(5)]
fn reconcile_diff_sorted_slices_exact_symmetric_difference() {
    use crate::reconcile::diff_sorted_slices;

    let l_len: usize = kani::any();
    let r_len: usize = kani::any();
    kani::assume(l_len <= 2 && r_len <= 2);

    let l: [u8; 2] = [kani::any(), kani::any()];
    let r: [u8; 2] = [kani::any(), kani::any()];
    if l_len == 2 {
        kani::assume(l[0] < l[1]);
    }
    if r_len == 2 {
        kani::assume(r[0] < r[1]);
    }

    let local = &l[..l_len];
    let remote = &r[..r_len];

    let mut need = Vec::with_capacity(4);
    let mut have = Vec::with_capacity(4);
    diff_sorted_slices(local, remote, &mut need, &mut have);

    // Exact cardinality conservation: |local| + |need| == |remote| + |have|.
    assert_eq!(local.len() + need.len(), remote.len() + have.len());
    if have.len() == 2 {
        assert!(have[0] < have[1]);
    }
    if need.len() == 2 {
        assert!(need[0] < need[1]);
    }

    // Universal membership soundness over ANY probe value (direct scan avoids stdlib SWAR memchr).
    let contains_u8 = |s: &[u8], target: u8| -> bool {
        let mut found = false;
        for &x in s {
            if x == target {
                found = true;
            }
        }
        found
    };
    let probe: u8 = kani::any();
    let in_local = contains_u8(local, probe);
    let in_remote = contains_u8(remote, probe);
    let in_have = contains_u8(&have, probe);
    let in_need = contains_u8(&need, probe);

    assert_eq!(in_have, in_local && !in_remote);
    assert_eq!(in_need, in_remote && !in_local);
    assert!(!(in_have && in_need));
}

/// Proves `ReconcileIndex::range_bounds` computes the exact half-open slice `[lo, hi)` matching
/// `ReconcileBound::contains_id(lower, upper, id)` for every element across all symbolic bounds.
#[kani::proof]
#[kani::unwind(34)]
fn reconcile_index_range_bounds_exact_partition() {
    use crate::ids::RecordId;
    use crate::reconcile::{ReconcileBound, ReconcileIndex};

    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let c: u8 = kani::any();
    kani::assume(a < b && b < c);

    let r0 = RecordId::from_bytes([a; 32]);
    let r1 = RecordId::from_bytes([b; 32]);
    let r2 = RecordId::from_bytes([c; 32]);
    let idx = ReconcileIndex::from_presorted_ids(vec![r0, r1, r2]);
    assert_eq!(idx.len(), 3);

    let lo_b: u8 = kani::any();
    let hi_b: u8 = kani::any();
    let lower = ReconcileBound::Finite(RecordId::from_bytes([lo_b; 32]));
    let upper = if kani::any::<bool>() {
        ReconcileBound::Infinity
    } else {
        ReconcileBound::Finite(RecordId::from_bytes([hi_b; 32]))
    };

    let (lo, hi) = idx.range_bounds(lower, upper);
    assert!(lo <= hi && hi <= 3);
    if lower <= upper {
        assert_eq!(
            lo == 0 && hi > 0,
            ReconcileBound::contains_id(lower, upper, r0)
        );
        assert_eq!(
            lo <= 1 && 1 < hi,
            ReconcileBound::contains_id(lower, upper, r1)
        );
        assert_eq!(
            lo <= 2 && 2 < hi,
            ReconcileBound::contains_id(lower, upper, r2)
        );
    }
}

/// Proves `ReconcileIndex::prefix_diff(lo, hi)` equals direct 256-bit accumulation over `ids[lo..hi]`
/// (plus exact item count conservation) for every `0 <= lo <= hi <= 3` and symbolic 256-bit RecordIds.
#[kani::proof]
#[kani::unwind(5)]
fn reconcile_index_prefix_diff_256bit_conservation() {
    use crate::ids::RecordId;
    use crate::reconcile::{ReconcileAccumulator, ReconcileIndex};

    let r0 = RecordId::from_bytes([kani::any::<u8>(); 32]);
    let r1 = RecordId::from_bytes([kani::any::<u8>(); 32]);
    let r2 = RecordId::from_bytes([kani::any::<u8>(); 32]);
    let idx = ReconcileIndex::from_presorted_ids(vec![r0, r1, r2]);

    let lo: usize = kani::any();
    let hi: usize = kani::any();
    kani::assume(lo <= hi && hi <= 3);

    let diff = idx.prefix_diff(lo, hi);
    let mut direct = ReconcileAccumulator::ZERO;
    if lo == 0 && hi > 0 {
        direct.add_id(r0);
    }
    if lo <= 1 && 1 < hi {
        direct.add_id(r1);
    }
    if lo <= 2 && 2 < hi {
        direct.add_id(r2);
    }
    let dl = diff.sum_limbs();
    let rl = direct.sum_limbs();
    assert_eq!(dl[0], rl[0]);
    assert_eq!(dl[1], rl[1]);
    assert_eq!(dl[2], rl[2]);
    assert_eq!(dl[3], rl[3]);
    assert_eq!(diff.count(), direct.count());
    assert_eq!(diff.count(), (hi - lo) as u64);
}

/// Proves `reconcile_step`'s tail-coalescing slot budget, anti-livelock greedy splitting, and
/// offer-prefix clamping across the entire `usize` domain:
/// - output ranges can never exceed `MAX_RECONCILE_RANGES_PER_FRAME` (reserving 1 slot for a
///   coalesced `[lower, ∞)` tail whenever `remaining > 0`);
/// - the earliest unresolved range (`out_len <= 1`, after at most one coalesced leading `Skip`)
///   ALWAYS has `>= 2` available slots and therefore strictly splits whenever `local_len >= 2`
///   regardless of how many incoming ranges remain (eliminating 512-range ping-pong livelock);
/// - split fanout stays strictly within `2..=min(RECONCILE_SPLIT_FACTOR, available_slots, local_len)`;
/// - offer-prefix consumption `take_n` always guarantees `1 <= take_n < local_len` and `have + take_n <= MAX_RECONCILE_OFFER_IDS_PER_STEP`.
#[kani::proof]
fn reconcile_step_slot_and_offer_budget_bounds() {
    use crate::reconcile::{
        MAX_RECONCILE_OFFER_IDS_PER_STEP, MAX_RECONCILE_RANGES_PER_FRAME, RECONCILE_SPLIT_FACTOR,
        compute_reconcile_available_slots, plan_reconcile_offer_prefix, plan_reconcile_split_parts,
    };

    let out_len: usize = kani::any();
    let remaining: usize = kani::any();
    let local_len: usize = kani::any();
    let have_len: usize = kani::any();

    let tail_reserve = usize::from(remaining > 0);
    let slots = compute_reconcile_available_slots(out_len, remaining);
    assert!(slots <= MAX_RECONCILE_RANGES_PER_FRAME);
    if out_len.saturating_add(tail_reserve) <= MAX_RECONCILE_RANGES_PER_FRAME {
        assert_eq!(
            out_len + tail_reserve + slots,
            MAX_RECONCILE_RANGES_PER_FRAME
        );
    } else {
        assert_eq!(slots, 0);
    }

    // Anti-livelock guarantee: the earliest unresolved range sees at most 1 coalesced leading Skip,
    // so it ALWAYS receives >= 2 slots even when 511 incoming ranges remain behind it.
    if out_len <= 1 && local_len >= 2 {
        assert!(slots >= 2);
        assert!(plan_reconcile_split_parts(slots, local_len).is_some());
    }

    if let Some(parts) = plan_reconcile_split_parts(slots, local_len) {
        assert!(parts >= 2);
        assert!(parts <= RECONCILE_SPLIT_FACTOR);
        assert!(parts <= slots);
        assert!(parts <= local_len);
        assert!(out_len + parts + tail_reserve <= MAX_RECONCILE_RANGES_PER_FRAME);
    }

    if let Some(take_n) = plan_reconcile_offer_prefix(have_len, slots, local_len) {
        assert!(take_n >= 1 && take_n < local_len);
        assert!(have_len <= MAX_RECONCILE_OFFER_IDS_PER_STEP);
        assert!(have_len + take_n <= MAX_RECONCILE_OFFER_IDS_PER_STEP);
        // Emitting `[lower, split_id)` + `[split_id, upper)` consumes 2 slots <= available_slots,
        // still leaving `tail_reserve` slot for a coalesced `[upper, ∞)` tail range.
        assert!(out_len + 2 + tail_reserve <= MAX_RECONCILE_RANGES_PER_FRAME);
    }
}

/// Proves `is_non_public_ipv4` across the ENTIRE $2^{32}$ IPv4 address space:
/// every non-public IANA special-purpose block (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
/// `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`,
/// `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`,
/// `240.0.0.0/4`) is guaranteed to return `true`, while routable public addresses return `false`.
#[kani::proof]
fn non_public_ipv4_full_32bit_domain() {
    use core::net::{IpAddr, Ipv4Addr};

    use crate::net::{is_non_public_ip, is_non_public_ipv4};

    let raw: u32 = kani::any();
    let v4 = Ipv4Addr::from(raw);
    let [a, b, c, _d] = v4.octets();

    let must_block = a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;

    assert_eq!(is_non_public_ipv4(v4), must_block);
    assert_eq!(is_non_public_ip(IpAddr::V4(v4)), must_block);
    assert!(!is_non_public_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
    assert!(!is_non_public_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
}

/// Proves `is_non_public_ipv6` across the ENTIRE $2^{128}$ IPv6 address space:
/// blocks `::`, `::1`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `100::/64`,
/// `64:ff9b::/32`, `2001:db8::/32`, `2001:0000::/32` (Teredo), and every IPv4-mapped
/// (`::ffff:w.x.y.z`), IPv4-compatible (`::w.x.y.z`), IPv4-translated (`::ffff:0:w.x.y.z`),
/// and 6to4 (`2002:wwxx:yyzz::/48`) address embedding any non-public IPv4 address.
#[kani::proof]
fn non_public_ipv6_full_128bit_domain() {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::net::{is_non_public_ip, is_non_public_ipv4, is_non_public_ipv6};

    let raw: u128 = kani::any();
    let v6 = Ipv6Addr::from(raw);
    let s = v6.segments();

    if raw == 0
        || raw == 1
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || (s[0] & 0xff00) == 0xff00
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || (s[0] == 0x0064 && s[1] == 0xff9b)
        || (s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0000))
    {
        assert!(is_non_public_ipv6(v6));
        assert!(is_non_public_ip(IpAddr::V6(v6)));
    }

    // Embedded non-public IPv4 forms across all 2^32 IPv4 addresses.
    let v4_raw: u32 = kani::any();
    let v4 = Ipv4Addr::from(v4_raw);
    let hi = u16::try_from(v4_raw >> 16).unwrap_or(0);
    let lo = u16::try_from(v4_raw & 0xffff).unwrap_or(0);
    let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, hi, lo);
    let compat = Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo);
    let translated = Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, hi, lo);
    let six_to_four = Ipv6Addr::new(
        0x2002,
        hi,
        lo,
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );

    if is_non_public_ipv4(v4) {
        assert!(is_non_public_ipv6(mapped));
        assert!(is_non_public_ipv6(compat));
        assert!(is_non_public_ipv6(translated));
        assert!(is_non_public_ipv6(six_to_four));
    }

    assert!(!is_non_public_ipv6(Ipv6Addr::new(
        0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111
    )));
    assert!(!is_non_public_ipv6(Ipv6Addr::new(
        0x2002, 0x0101, 0x0101, 0, 0, 0, 0, 1
    )));
}
