//! Event-Driven Replication Fabric (backbone + isolated Drop subsystem):
//! - Depends strictly on `node-substrate` (zero transport/SQLite/WASM driver dependencies).
//! - Plane A: E2EE Gossip Pub/Sub (`RecordPush`, `StateDigest`, `Ephemeral::{Presence, EditDelta}`).
//! - Plane B: Authenticated `PeerLink` (`Sync` + `Fetch` + isolated `Drop` blind store-and-forward),
//!   durable `SyncObligation` × `OfflineDeliveryObligation`, `DurableAckV1` (backed by
//!   `RetentionPinReceipt`), and Shared AOI intersection $S$ caching.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod blob_fetch;
pub mod ceremonies;
pub mod control_sync;
pub mod direct;
pub mod drop;
pub mod engine;
pub mod facade;
pub mod facade_impl;
pub mod gossip;
#[cfg(kani)]
mod kani_proofs;
pub mod obligations;
pub mod sync;
pub mod wire;

pub use direct::{
    DirectStreamFilter, DirectStreamHandle, DirectStreamListener, DirectStreamSpec,
    DirectStreamUnregister,
};

pub use drop::{
    BlindCipherEnvelopeV1, BlindDropCustodianMode, BlindDropPutReq, BlindDropPutResp,
    BlindDropStreamKind, BlindDropSubChallenge, BlindDropSubReq, BlindMailboxKeys,
    BlindMailboxSubAuth, BlindPayloadV1, BlindVolunteerCardV1, BlindVolunteerGossipV1,
    CustodianCoverage, DEFAULT_BLIND_CACHE_MAX_BYTES, DEFAULT_BLIND_MAILBOX_MAX_BYTES,
    DEFAULT_BLIND_POW_DIFFICULTY_BITS, DEFAULT_DROP_DISK_FLOOR_BYTES, DEFAULT_DROP_TTL_MS,
    DEFAULT_VOLUNTEER_POW_BITS, DropBucketId, DropBucketRange, DropBucketWatermark, DropCandidate,
    DropCursorState, DropEnvelopeV1, DropPendingEntry, DropPutDecision, DropQuotaPolicy,
    DropStoredMeta, DropStreamFrame, DropSubscribeCursor, DropUserEnvelopeV1,
    MAX_BLIND_POW_DIFFICULTY_BITS, MAX_DROP_ENVELOPE_BYTES, MAX_DROP_ITEMS_PER_BUCKET,
    MAX_DROP_ITEMS_TOTAL, MAX_DROP_TTL_MS, MAX_KNOWN_VOLUNTEERS, MAX_PENDING_DEP_QUEUE,
    MAX_PEX_CARDS, OfflineDeliveryObligation, OfflineDeliveryState, OfflineInviteAdmissionV1,
    OfflineInviteClaimV1, UserDropPayloadV1, blind_volunteer_topic_id, compute_blind_pow_hash,
    derive_blind_mailbox_id, derive_domain_blind_mailbox, derive_domain_drop_bucket,
    derive_invite_claim_mailbox_reader, derive_invite_claim_mailbox_writer,
    derive_user_blind_mailbox, derive_user_drop_bucket, select_blind_drop_custodians,
    select_drop_custodians, solve_first_write_pow, solve_volunteer_pow, verify_drop_put_ack,
    verify_first_write_pow, verify_volunteer_pow,
};
pub use engine::{FabricError, FabricNode};
pub use facade::{
    AppendRecordRequest, ApproverPairingSnapshot, ApproverPairingStateSnapshot, AreaOfInterest,
    DomainGenesisSpec, DomainInfoSnapshot, DomainSyncPhase, DomainSyncProgressSnapshot,
    EnrolleePairingPhase, EnrolleePairingSnapshot, EphemeralMessage, EphemeralPublishRequest,
    FabricCeremonies, FabricDataPlane, FabricEvent, FabricFacade, FabricFuture, FabricNodeStatus,
    FabricStorageAdmin, InvitationClaimPhase, NodeIdentityStatus, ObjectRecordPage, OpenedRecord,
    PendingInvitationSnapshot, ProgressCounter,
};
pub use obligations::SyncObligationEntry;
pub use wire::{
    AckCoverageKind, AckScope, CeremonyKindV1, ConnectionPreambleV1, DirectStreamAcceptV1,
    DirectStreamMode, DirectStreamOpenV1, DropTtlMs, DurableAckV1, EphemeralChannel,
    EphemeralClass, EphemeralPayload, EphemeralTarget, FinalizeSyncResponsePayload, GossipFrameV1,
    HandoverRootSecret, MAX_DIRECT_STREAM_FRAME_BYTES, MAX_DROP_BUCKETS_PER_STREAM,
    MAX_EPHEMERAL_CHANNEL_BYTES, MAX_EPHEMERAL_PAYLOAD_BYTES, MAX_GOSSIP_PEER_QUERY_TARGETS,
    ObjectScope, PeerCaps, PeerLinkReq, PeerLinkResp, PeerLinkServerHandshake, PeerQueryTargetV1,
    ProtocolFlags, ProtocolMismatch, SPACEKERNEL_ALPN, SessionHandshakeAckV1, StorageClass,
    StreamOpenHeaderV1, SyncControlsResponsePayload, VerifiedDurableAck, VerifiedFabricPeerLink,
};

/// Single unified peer-fabric ALPN registered on the peripheral network driver by the composition root
/// (alongside `iroh_gossip::ALPN`, which the network driver registers automatically).
pub const FABRIC_ALPNS: [&[u8]; 1] = [SPACEKERNEL_ALPN];

// Transparent re-export of pure value types from `node-substrate`.
pub use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, Argon2idParams, BaseWritePolicy, BlobChunkId,
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, BlobRef, BlobStorageStats,
    BlobWriteSessionId, BoundedCanonicalSet, CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE,
    CachePolicy, CanonicalSet, CeremonySecret, ChunkDescriptor, ChunkEncoding, ChunkKey,
    ChunkLogicalLen, ContentHash, ControlApplyDelta, DEFAULT_LOG_MERGEABLE_PARENTS, DagPolicy,
    DecodeError, Decoder, DeviceEndpointBeaconV1, DeviceEndpointDirectory, DeviceId,
    DeviceIdentity, DeviceRef, DeviceStatus, DomainBootstrapBundle, DomainControlId,
    DomainControlOp, DomainControlRecordV1, DomainFeatureFlags, DomainGenesisV1,
    DomainInvitationV1, DomainRosterPage, DomainState, DomainStorageAccounting, DomainTopology,
    ENCRYPTED_CARD_ARMOR_PREFIX, Ed25519PublicKey, Ed25519Signature, Encoder,
    EncryptedRecoveryCard, EncryptedRecoveryCardPreview, EndpointId, GcStepOutcome, GrantAudience,
    GrantableRole, GroupId, HalError, HistorySealV1, HpkeBox, HpkeKeyPair, HpkePublicKey,
    IdentityProfileId, InlinePayload, InvitationBundleV1, InvitationEntrypoint, InvitationId,
    JoinGrantLifecycle, JoinGrantSpec, JoinGrantState, KernelError, KeyEpochTransition,
    KeyHostSecurityTier, LeaseId, LocalNode, LocalWorkEntry, LocalWorkReason,
    MAX_DOMAIN_CONTROL_PARENTS, MAX_HISTORY_SEAL_CHUNKS, MAX_INLINE_RECORD_BYTES,
    MAX_INLINE_SEAL_RECORDS, MAX_MERGEABLE_PARENTS, MAX_RECOVERY_HINT_BYTES,
    MAX_RETAINED_REFS_PER_RECORD, MIN_RECOVERY_PASSWORD_CHARS, MergeableParentCap, NodeError,
    NodeStorageAccounting, ObjectFlags, ObjectFrontierTipV1, ObjectGenesisV1, ObjectHeadSummary,
    ObjectId, ObjectLease, ObjectNonce, ObjectRecordCursor, ObjectRecordPageLimit,
    ObjectRecordQuery, OperationId, PASSWORD_CARD_TYPE, PLAINTEXT_CARD_TYPE, PairingBundleV1,
    PairingCeremonyId, PairingOfferV1, PhaseFrontierSeal, PhaseSecret, ProtocolProfileId,
    RecordBodyV1, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, RecordSummary,
    RecordSummaryPage, RecoveryAssistBundleV1, RecoveryCard, RecoveryCardBytes, RecoveryCardId,
    RecoveryCardScheme, RecoveryError, RecoveryHint, RecoveryMaterialBinding, RecoveryPhrase,
    RecoveryPublicKey, RecoveryWireReq, RecoveryWireResp, RecoveryWords, RefScope, RetentionPin,
    RetentionPinReceipt, RetentionPinRequest, RetentionRef, Role, RosterPageLimit, RosterPageQuery,
    RotationContext, STORAGE_VERSION_V1, ScanDirection, SchemaVersion, SealChunkCoord,
    SealChunkCount, SealedMembership, SignedRecordV1, SpaceId, StorageGateAction, StorageGateError,
    StorageReclaimReport, StorageVersionDecision, SubkeyClaimV1, SubkeyId, SubkeyOriginPage,
    SubkeyOriginQuery, SubkeyOriginSummary, TipsPageLimit, TipsQuery, TopicId, TopicScope, TypeId,
    USER_CONTROL_GENESIS_PREV_HASH, UserControlOp, UserControlRecordV1, UserControlSigner,
    UserDeviceStatus, UserDeviceSummary, UserId, UserIdentity, WireValue, WritePolicy,
    check_storage_version, decode_storage_version, derive_content_hash, derive_history_seal_root,
    derive_parents_digest, derive_scoped_topic_keys, encode_storage_version,
    evaluate_numeric_storage_gate, evaluate_storage_gate, is_non_public_ip, is_non_public_ipv4,
    is_non_public_ipv6, open_pairing_bootstrap, seal_pairing_bootstrap, storage_gate_error_to_hal,
};
