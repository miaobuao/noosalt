#![no_main]

use libfuzzer_sys::fuzz_target;
use peer_fabric::{
    AckCoverageKind, AckScope, CustodianCoverage, DropBucketWatermark, DropCursorState,
    DropEnvelopeV1, DropPendingEntry, DropStoredMeta, DropStreamFrame, DropSubscribeCursor,
    DropTtlMs, DropUserEnvelopeV1, DurableAckV1, EphemeralClass, GossipFrameV1, ObjectScope,
    OfflineDeliveryObligation, OfflineDeliveryState, PeerCaps, PeerLinkReq, PeerLinkResp,
    PeerLinkServerHandshake, ProtocolMismatch, StorageClass, SyncObligationEntry,
    UserDropPayloadV1, VerifiedDurableAck,
};
use protocol_core::{
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, ChunkLogicalLen,
    RangeFingerprint, ReconcileBound, ReconcileMessageV1, ReconcileRangePayload, ReconcileRangeV1,
    WireValue, compress_blob_chunk, decompress_blob_chunk_exact, split_fastcdc,
};
use replica_kernel::{
    BlobRef, CipherObjectV1, DeviceEndpointBeaconV1, DomainBootstrapBundle, DomainControlRecordV1,
    DomainFeatureFlags, DomainGenesisV1, DomainInvitationV1, DomainTopology, EncryptedRecoveryCard,
    HandshakeAuth, HandshakeHello, HistorySealV1, InvitationBundleV1, InvitationWireReq,
    InvitationWireResp, JoinGrantSpec, KeyDistributionPayloadV1, KeyEpochTransition,
    KeyShardEntryV1, KeyShardInclusionProofV1, KeyShardProofLevelV1, KeyShardV1, LocalWorkEntry,
    ManifestBranchNodeV1, ManifestBranchRef, ObjectFrontierTipV1, ObjectGenesisV1,
    ObjectHeadCoreV1, PairingBundleV1, PairingWireReq, PairingWireResp, RangeNodeDigest,
    RecordMetaV1, RecoveryAssistBundleV1, RecoveryCard, RecoveryWireReq, RecoveryWireResp,
    RefScope, SignedRecordV1, UserControlRecordV1,
};
use space_os::runtime_services::model::ClientPreferences;
use space_os::{DirOpV1, LogPayloadV1, NodeFlags, NodeKind};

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
    // Core protocol and replica kernel wire types
    check_canonical::<CipherObjectV1>(data);
    check_canonical::<SignedRecordV1>(data);
    check_canonical::<DomainControlRecordV1>(data);
    check_canonical::<UserControlRecordV1>(data);
    check_canonical::<DeviceEndpointBeaconV1>(data);
    check_canonical::<KeyEpochTransition>(data);
    check_canonical::<ObjectFrontierTipV1>(data);
    check_canonical::<DomainGenesisV1>(data);
    check_canonical::<DomainTopology>(data);
    check_canonical::<DomainFeatureFlags>(data);
    check_canonical::<HistorySealV1>(data);
    check_canonical::<ObjectGenesisV1>(data);
    check_canonical::<HandshakeHello>(data);
    check_canonical::<HandshakeAuth>(data);
    check_canonical::<JoinGrantSpec>(data);
    check_canonical::<DomainInvitationV1>(data);
    check_canonical::<PairingBundleV1>(data);
    check_canonical::<InvitationBundleV1>(data);
    check_canonical::<RecoveryAssistBundleV1>(data);
    check_canonical::<DomainBootstrapBundle>(data);
    check_canonical::<PairingWireReq>(data);
    check_canonical::<PairingWireResp>(data);
    check_canonical::<InvitationWireReq>(data);
    check_canonical::<InvitationWireResp>(data);
    check_canonical::<RecoveryWireReq>(data);
    check_canonical::<RecoveryWireResp>(data);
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
    check_canonical::<ObjectHeadCoreV1>(data);
    check_canonical::<RecordMetaV1>(data);

    // Peer fabric wire & durable state types
    check_canonical::<StorageClass>(data);
    check_canonical::<ProtocolMismatch>(data);
    check_canonical::<PeerCaps>(data);
    check_canonical::<PeerLinkServerHandshake>(data);
    check_canonical::<ObjectScope>(data);
    check_canonical::<DropTtlMs>(data);
    check_canonical::<EphemeralClass>(data);
    check_canonical::<AckCoverageKind>(data);
    check_canonical::<AckScope>(data);
    check_canonical::<DropCursorState>(data);
    check_canonical::<DropSubscribeCursor>(data);
    check_canonical::<DropBucketWatermark>(data);
    check_canonical::<GossipFrameV1>(data);
    check_canonical::<DurableAckV1>(data);
    check_canonical::<VerifiedDurableAck>(data);
    check_canonical::<PeerLinkReq>(data);
    check_canonical::<PeerLinkResp>(data);
    check_canonical::<DropStreamFrame>(data);
    check_canonical::<DropEnvelopeV1>(data);
    check_canonical::<DropUserEnvelopeV1>(data);
    check_canonical::<UserDropPayloadV1>(data);
    check_canonical::<DropStoredMeta>(data);
    check_canonical::<DropPendingEntry>(data);
    check_canonical::<CustodianCoverage>(data);
    check_canonical::<OfflineDeliveryState>(data);
    check_canonical::<OfflineDeliveryObligation>(data);
    check_canonical::<SyncObligationEntry>(data);

    // Space OS projector & client preference wire types
    check_canonical::<NodeKind>(data);
    check_canonical::<NodeFlags>(data);
    check_canonical::<DirOpV1>(data);
    check_canonical::<LogPayloadV1>(data);
    check_canonical::<ClientPreferences>(data);

    // Plaintext and encrypted recovery card parsing must never panic and must roundtrip canonically.
    if let Ok(card) = RecoveryCard::import(data) {
        let re = card.expose_bytes();
        assert_eq!(re.as_bytes(), data);
    }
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
