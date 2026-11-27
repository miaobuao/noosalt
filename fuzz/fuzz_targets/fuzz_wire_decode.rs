#![no_main]

use libfuzzer_sys::fuzz_target;
use peer_fabric::{
    DropEnvelopeV1, DropStreamFrame, DropUserEnvelopeV1, DurableAckV1, GossipFrameV1, PeerLinkReq,
    PeerLinkResp,
};
use protocol_core::{
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, ChunkLogicalLen,
    RangeFingerprint, ReconcileBound, ReconcileMessageV1, ReconcileRangePayload, ReconcileRangeV1,
    WireValue, compress_blob_chunk, decompress_blob_chunk_exact, split_fastcdc,
};
use replica_kernel::{
    BlobRef, CipherObjectV1, ColdRecordMeta, DomainControlRecordV1, DomainInvitationV1,
    EncryptedRecoveryCard, InvitationWireReq, InvitationWireResp, KernelCheckpointV1,
    KeyDistributionPayloadV1, KeyShardEntryV1, KeyShardInclusionProofV1, KeyShardProofLevelV1,
    KeyShardV1, LocalWorkEntry, ManifestBranchNodeV1, ManifestBranchRef, ObjectCheckpointV1,
    PairingWireReq, PairingWireResp, RangeNodeDigest, RecoveryWireReq, RecoveryWireResp, RefScope,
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
    check_canonical::<ReconcileBound>(data);
    check_canonical::<RangeFingerprint>(data);
    check_canonical::<ReconcileRangePayload>(data);
    check_canonical::<ReconcileRangeV1>(data);
    check_canonical::<ReconcileMessageV1>(data);
    check_canonical::<ManifestBranchRef>(data);
    check_canonical::<ManifestBranchNodeV1>(data);
    check_canonical::<BlobRef>(data);
    check_canonical::<KeyShardEntryV1>(data);
    check_canonical::<KeyShardV1>(data);
    check_canonical::<RangeNodeDigest>(data);
    check_canonical::<KeyShardProofLevelV1>(data);
    check_canonical::<KeyShardInclusionProofV1>(data);
    check_canonical::<KeyDistributionPayloadV1>(data);
    check_canonical::<RefScope>(data);
    check_canonical::<LocalWorkEntry>(data);
    check_canonical::<ColdRecordMeta>(data);
    check_canonical::<ObjectCheckpointV1>(data);
    check_canonical::<KernelCheckpointV1>(data);

    // Encrypted recovery card binary/armor parsing must never panic and must roundtrip canonically.
    if let Ok(card) = EncryptedRecoveryCard::from_bytes_or_armor(data) {
        let re = card.to_bytes();
        assert!(EncryptedRecoveryCard::from_bytes(&re).ok() == Some(card));
    }

    // FastCDC + Zstd roundtrip invariant on arbitrary payloads.
    if !data.is_empty() && data.len() <= 65_536 {
        let splits = split_fastcdc(data);
        let mut cursor = 0usize;
        for sp in splits {
            assert_eq!(sp.offset(), cursor);
            let slice = &data[sp.offset()..sp.offset() + sp.length()];
            cursor += sp.length();
            let comp = compress_blob_chunk(
                slice,
                BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast),
            );
            let plain =
                decompress_blob_chunk_exact(comp.codec(), comp.as_bytes(), sp.logical_len())
                    .expect("valid roundtrip");
            assert_eq!(plain.as_slice(), slice);
        }
        assert_eq!(cursor, data.len());
    }

    // Bounded zstd decompression must never panic or expand beyond expected_len.
    if data.len() >= 2 {
        let raw_len = u32::from(data[0]) * 64 + u32::from(data[1]);
        if let Ok(expected_len) = ChunkLogicalLen::try_from_u32(raw_len) {
            let _ = decompress_blob_chunk_exact(BlobCompressionV1::Zstd, &data[2..], expected_len);
        }
    }
});
