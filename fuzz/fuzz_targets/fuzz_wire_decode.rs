#![no_main]

use libfuzzer_sys::fuzz_target;
use peer_fabric::{
    DropEnvelopeV1, DropStreamFrame, DropUserEnvelopeV1, DurableAckV1, GossipFrameV1,
    PeerLinkReq, PeerLinkResp,
};
use protocol_core::{BlobCompressionV1, WireValue, decompress_blob_chunk_exact};
use replica_kernel::{
    CipherObjectV1, DomainControlRecordV1, DomainInvitationV1, InvitationWireReq,
    InvitationWireResp, PairingWireReq, PairingWireResp, RecoveryWireReq, RecoveryWireResp,
    SignedRecordV1, UserControlRecordV1,
};

fn check_canonical<T: WireValue>(data: &[u8]) {
    if let Ok(val) = T::from_canonical_bytes(data) {
        let reencoded = val.to_canonical_bytes();
        assert_eq!(
            reencoded.as_slice(),
            data,
            "canonical bijection violation in {}",
            std::any::type_name::<T>()
        );
        let roundtrip = T::from_canonical_bytes(&reencoded).expect("re-decode canonical");
        assert_eq!(roundtrip.to_canonical_bytes(), reencoded);
    }
}

fuzz_target!(|data: &[u8]| {
    check_canonical::<CipherObjectV1>(data);
    check_canonical::<SignedRecordV1>(data);
    check_canonical::<DomainControlRecordV1>(data);
    check_canonical::<UserControlRecordV1>(data);
    check_canonical::<DomainInvitationV1>(data);
    check_canonical::<PairingWireReq>(data);
    check_canonical::<PairingWireResp>(data);
    check_canonical::<InvitationWireReq>(data);
    check_canonical::<InvitationWireResp>(data);
    check_canonical::<RecoveryWireReq>(data);
    check_canonical::<RecoveryWireResp>(data);
    check_canonical::<GossipFrameV1>(data);
    check_canonical::<DurableAckV1>(data);
    check_canonical::<PeerLinkReq>(data);
    check_canonical::<PeerLinkResp>(data);
    check_canonical::<DropStreamFrame>(data);
    check_canonical::<DropEnvelopeV1>(data);
    check_canonical::<DropUserEnvelopeV1>(data);

    // Bounded zstd decompression must never panic or expand beyond expected_len.
    if data.len() >= 2 {
        let expected_len = u32::from(data[0]) * 64 + u32::from(data[1]);
        let _ = decompress_blob_chunk_exact(
            BlobCompressionV1::Zstd,
            &data[2..],
            expected_len,
        );
    }
});
