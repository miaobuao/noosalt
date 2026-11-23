use crate::codec::{Decoder, Encoder, SchemaVersion, WireValue};
use crate::replication::{DomainSyncFingerprint, DomainSyncItem, DomainSyncRangeClaim};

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
    assert!(cap_u8 <= Decoder::MAX_DECODE_PREALLOC_BYTES);

    let cap_claim = Decoder::prealloc_capacity::<DomainSyncRangeClaim>(declared);
    assert!(cap_claim <= declared);
    assert!(
        cap_claim
            .checked_mul(std::mem::size_of::<DomainSyncRangeClaim>())
            .is_some_and(|bytes| bytes <= Decoder::MAX_DECODE_PREALLOC_BYTES)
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
#[kani::unwind(34)]
fn domain_sync_fingerprint_group_laws() {
    let a = DomainSyncFingerprint(kani::any());
    let b = DomainSyncFingerprint(kani::any());
    let c = DomainSyncFingerprint(kani::any());

    // Additive identity and self-cancellation mod 2^256.
    assert_eq!(a.combine(DomainSyncFingerprint::ZERO), a);
    assert_eq!(a.difference(DomainSyncFingerprint::ZERO), a);
    assert_eq!(a.difference(a), DomainSyncFingerprint::ZERO);

    // Commutativity and associativity.
    assert_eq!(a.combine(b), b.combine(a));
    assert_eq!(a.combine(b).combine(c), a.combine(b.combine(c)));

    // Exact prefix subtraction inverse.
    assert_eq!(a.combine(b).difference(a), b);
    assert_eq!(a.difference(b).combine(b), a);
}

#[kani::proof]
#[kani::unwind(12)]
fn domain_sync_leaf_decode_bounded_no_panic() {
    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    let _ = DomainSyncItem::from_canonical_bytes(slice).is_ok();
    let _ = DomainSyncRangeClaim::from_canonical_bytes(slice).is_ok();
}
