//! Deterministic randomized anti-malleability & zero-panic fuzz regression suite
//! covering ALL top-level L1 & L3 `WireValue` protocol envelopes (mirrors `fuzz_wire_decode`
//! inside standard `cargo nextest` so CI always exercises every wire decoder).

use node_substrate::{
    CipherObjectV1, InvitationWireReq, InvitationWireResp, PairingWireReq, PairingWireResp,
    RecoveryWireReq, RecoveryWireResp,
};
use peer_fabric::{
    AckCoverageKind, AckScope, DomainControlRecordV1, DomainInvitationV1, DropBucketWatermark,
    DropCursorState, DropEnvelopeV1, DropStreamFrame, DropSubscribeCursor, DropTtlMs,
    DropUserEnvelopeV1, DurableAckV1, EphemeralClass, GossipFrameV1, ObjectScope, PeerCaps,
    PeerLinkReq, PeerLinkResp, SignedRecordV1, StorageClass, UserControlRecordV1, WireValue,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            for (d, s) in chunk.iter_mut().zip(b.iter()) {
                *d = *s;
            }
        }
    }
}

fn assert_canonical_bijection<T: WireValue>(data: &[u8]) {
    if let Ok(val) = T::from_canonical_bytes(data) {
        let reencoded = val.to_canonical_bytes();
        assert_eq!(
            reencoded.as_slice(),
            data,
            "canonical bijection violation in {}",
            std::any::type_name::<T>()
        );
        let roundtrip = T::from_canonical_bytes(&reencoded).expect("canonical re-decode");
        assert_eq!(roundtrip.to_canonical_bytes(), reencoded);
    }
}

fn check_all_wire_decoders(data: &[u8]) {
    assert_canonical_bijection::<StorageClass>(data);
    assert_canonical_bijection::<PeerCaps>(data);
    assert_canonical_bijection::<ObjectScope>(data);
    assert_canonical_bijection::<DropTtlMs>(data);
    assert_canonical_bijection::<EphemeralClass>(data);
    assert_canonical_bijection::<AckCoverageKind>(data);
    assert_canonical_bijection::<AckScope>(data);
    assert_canonical_bijection::<DropCursorState>(data);
    assert_canonical_bijection::<DropSubscribeCursor>(data);
    assert_canonical_bijection::<DropBucketWatermark>(data);
    assert_canonical_bijection::<CipherObjectV1>(data);
    assert_canonical_bijection::<SignedRecordV1>(data);
    assert_canonical_bijection::<DomainControlRecordV1>(data);
    assert_canonical_bijection::<UserControlRecordV1>(data);
    assert_canonical_bijection::<DomainInvitationV1>(data);
    assert_canonical_bijection::<PairingWireReq>(data);
    assert_canonical_bijection::<PairingWireResp>(data);
    assert_canonical_bijection::<InvitationWireReq>(data);
    assert_canonical_bijection::<InvitationWireResp>(data);
    assert_canonical_bijection::<RecoveryWireReq>(data);
    assert_canonical_bijection::<RecoveryWireResp>(data);
    assert_canonical_bijection::<GossipFrameV1>(data);
    assert_canonical_bijection::<DurableAckV1>(data);
    assert_canonical_bijection::<PeerLinkReq>(data);
    assert_canonical_bijection::<PeerLinkResp>(data);
    assert_canonical_bijection::<DropStreamFrame>(data);
    assert_canonical_bijection::<DropEnvelopeV1>(data);
    assert_canonical_bijection::<DropUserEnvelopeV1>(data);
}

#[test]
fn wire_decoders_fuzz_canonical_bijection_and_zero_panic() {
    let mut rng = SplitMix64(0x5EED_C0DE_2026_1126);

    // 1. Exhaustive 1-byte and CBOR-prefix edge cases (huge declared array/bytes lengths,
    //    non-canonical uint encodings, null/bool/indefinite-length markers).
    for b in 0u8..=255u8 {
        check_all_wire_decoders(&[b]);
        check_all_wire_decoders(&[0x82, b]);
        check_all_wire_decoders(&[0x83, 0x01, b]);
        check_all_wire_decoders(&[0x84, 0x01, b, 0x00]);
    }
    let pathological: [&[u8]; 8] = [
        &[],
        &[0x9f, 0xff],                                     // indefinite array
        &[0x5f, 0xff],                                     // indefinite bytes
        &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge 64-bit array length (OOM trap)
        &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge 64-bit bytes length (OOM trap)
        &[0x18, 0x01],                                     // non-canonical uint 1
        &[0x19, 0x00, 0x18],                               // non-canonical uint 24
        &[0x82, 0x01, 0x00, 0x00],                         // trailing garbage byte
    ];
    for case in pathological {
        check_all_wire_decoders(case);
    }

    // 2. 4,000 deterministic pseudo-random byte streams up to 96 bytes (including structured CBOR
    //    array headers with valid schema version prefix `[1, ...]`).
    let mut buf = [0u8; 96];
    for iter in 0..4_000usize {
        let len = rng.next_usize(buf.len() + 1);
        rng.fill_bytes(&mut buf[..len]);
        if iter % 2 == 0 && len >= 2 {
            // Bias half of corpus toward CBOR arrays starting with SchemaVersion = 1.
            let arity = u8::try_from((iter % 8) + 1).expect("arity");
            buf[0] = 0x80 | arity;
            buf[1] = 0x01;
        }
        check_all_wire_decoders(&buf[..len]);
    }
}
