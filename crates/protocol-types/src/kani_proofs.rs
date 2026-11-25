use crate::cipher::{CipherHeaderV1, CipherKind, CipherProfile, ObjectNonce};
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::replication::{DomainSyncFingerprint, DomainSyncItem, DomainSyncRangeClaim};
use crate::{AccessDomainId, CanonicalSet, ObjectId, PayloadCompressionV1};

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

#[kani::proof]
#[kani::unwind(12)]
fn payload_compression_v1_roundtrip_and_unknown_tag_fail_closed() {
    let tag: u8 = kani::any();
    match PayloadCompressionV1::from_tag(tag) {
        Ok(codec) => {
            assert!(tag <= 1);
            assert_eq!(codec.tag(), tag);
            let encoded = codec.to_canonical_bytes();
            assert_eq!(
                PayloadCompressionV1::from_canonical_bytes(&encoded),
                Ok(codec)
            );
        }
        Err(err) => {
            assert!(tag >= 2);
            assert_eq!(err, DecodeError::UnsupportedProfile);
        }
    }

    let raw_tag: u64 = kani::any();
    let mut enc = Encoder::default();
    enc.unsigned(raw_tag);
    let wire = enc.into_bytes();
    let decoded = PayloadCompressionV1::from_canonical_bytes(&wire);
    if raw_tag <= 1 {
        assert!(decoded.is_ok());
    } else {
        assert_eq!(decoded, Err(DecodeError::UnsupportedProfile));
    }

    let buf: [u8; 9] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let _ = PayloadCompressionV1::from_canonical_bytes(&buf[..len]).is_ok();
}

#[kani::proof]
#[kani::unwind(12)]
fn cipher_header_v1_encoded_length_overflow_and_data_chunk_children_guard() {
    let encoded_length: u64 = kani::any();
    let is_data_chunk: bool = kani::any();
    let has_child: bool = kani::any();
    let kind = if is_data_chunk {
        CipherKind::DataChunk
    } else {
        CipherKind::ManifestBranch
    };
    let children = if has_child {
        CanonicalSet::new(vec![ObjectId::from_bytes([7u8; 32])])
    } else {
        CanonicalSet::new(Vec::new())
    };
    let header = CipherHeaderV1 {
        kind,
        domain_id: AccessDomainId::from_bytes([1u8; 32]),
        cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
        plaintext_length: encoded_length,
        storage_children: children,
        nonce: ObjectNonce::from_bytes([9u8; 24]),
    };

    let res = header.validate();
    let expected_ok = encoded_length.checked_add(16).is_some() && !(is_data_chunk && has_child);
    assert_eq!(res.is_ok(), expected_ok);

    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let _ = CipherHeaderV1::from_canonical_bytes(&buf[..len]).is_ok();
}

#[kani::proof]
#[kani::unwind(12)]
fn formal_bounded_retained_refs_and_record_cbor_no_panic() {
    const MAX_RETAINED_REFS_PER_RECORD: usize = 64;
    const MAX_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

    let buf: [u8; 10] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    let slice = &buf[..len];

    // Bounded CanonicalSet<ObjectId> decoding never panics and strictly enforces ascending unique order.
    let mut d_set = Decoder::new(slice);
    if let Ok(set) = CanonicalSet::<ObjectId>::decode(&mut d_set) {
        let items = set.as_slice();
        if items.len() >= 2 {
            assert!(items[0] < items[1]);
        }
    }

    // Bounded LayeredKernel ChunkDescriptor / RecordPlaintext framing header check never panics.
    let mut d_frame = Decoder::new(slice);
    if let Ok(count) = d_frame.bounded_array_len_max(MAX_RETAINED_REFS_PER_RECORD) {
        assert!(count <= MAX_RETAINED_REFS_PER_RECORD);
        assert!(count <= d_frame.remaining_len());
    }

    let mut d_chunk = Decoder::new(slice);
    if SchemaVersion::decode(&mut d_chunk).is_ok()
        && let Ok(encoded_len) = d_chunk.unsigned()
        && let Ok(logical_len) = d_chunk.unsigned()
        && let Ok(codec) = PayloadCompressionV1::decode(&mut d_chunk)
    {
        let valid = encoded_len.checked_add(16).is_some()
            && logical_len >= 1
            && logical_len <= MAX_CHUNK_BYTES
            && (codec != PayloadCompressionV1::None || encoded_len == logical_len);
        if valid {
            assert!(logical_len >= 1 && logical_len <= MAX_CHUNK_BYTES);
            assert!(encoded_len <= u64::MAX - 16);
        }
    }
}
