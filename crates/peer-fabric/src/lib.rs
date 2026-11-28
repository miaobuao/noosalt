//! L3 Event-Driven Fabric (backbone + isolated Drop subsystem):
//! - Strictly depends ONLY on L2 `node-substrate` (zero `iroh`, `rusqlite`, `web-sys`,
//!   zero direct imports of L1/L0).
//! - Plane A: E2EE Gossip Pub/Sub (`RecordPush`, `StateDigest`, `Ephemeral::{Presence, EditDelta}`).
//! - Plane B: Authenticated `PeerLink` (`Sync` + `Fetch` + isolated `Drop` blind store-and-forward),
//!   durable `SyncObligation` × `OfflineDeliveryObligation`, `DurableAckV1` (backed by L2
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

pub mod ceremonies;
pub mod drop;
pub mod engine;
pub mod facade;
#[cfg(kani)]
mod kani_proofs;
pub mod wire;

pub use drop::{
    CustodianCoverage, DEFAULT_DROP_DISK_FLOOR_BYTES, DEFAULT_DROP_TTL_MS, DropBucketId,
    DropBucketRange, DropBucketWatermark, DropCandidate, DropCursorState, DropEnvelopeV1,
    DropPendingEntry, DropPutDecision, DropQuotaPolicy, DropStoredMeta, DropStreamFrame,
    DropSubscribeCursor, DropUserEnvelopeV1, MAX_DROP_ENVELOPE_BYTES, MAX_DROP_TTL_MS,
    MAX_PENDING_DEP_QUEUE, OfflineDeliveryObligation, OfflineDeliveryState, UserDropPayloadV1,
    derive_domain_drop_bucket, derive_user_drop_bucket, select_drop_custodians,
    verify_drop_put_ack,
};
pub use engine::{FabricError, FabricNode, SyncObligationEntry};
pub use facade::{
    AppendRecordRequest, ApproverPairingSnapshot, ApproverPairingStateSnapshot, AreaOfInterest,
    DomainGenesisSpec, DomainInfoSnapshot, DomainSyncPhase, DomainSyncProgressSnapshot,
    EnrolleePairingPhase, EnrolleePairingSnapshot, EphemeralMessage, EphemeralPublishRequest,
    FabricEvent, FabricFacade, FabricFuture, FabricNodeStatus, InvitationClaimPhase,
    NodeIdentityStatus, ObjectRecordPage, OpenedRecord, PendingInvitationSnapshot, ProgressCounter,
};
pub use wire::{
    AckCoverageKind, AckScope, DropTtlMs, DurableAckV1, EphemeralChannel, EphemeralClass,
    EphemeralPayload, EphemeralTarget, FinalizeSyncResponsePayload, GossipFrameV1,
    MAX_EPHEMERAL_CHANNEL_BYTES, MAX_EPHEMERAL_PAYLOAD_BYTES, ObjectScope, PEER_LINK_ALPN,
    PeerCaps, PeerLinkReq, PeerLinkResp, ProtocolFlags, StorageClass, SyncControlsResponsePayload,
    VerifiedDurableAck, VerifiedFabricPeerLink,
};

/// All L3 peer-fabric ALPNs registered on the peripheral network driver by the composition root.
pub const FABRIC_ALPNS: [&[u8]; 4] = [PEER_LINK_ALPN, PAIRING_ALPN, INVITATION_ALPN, RECOVERY_ALPN];

// Transparent re-export of pure value types from L2.
pub use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, Argon2idParams, BaseWritePolicy, BlobChunkId,
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, BlobRef, BlobStorageStats,
    BlobWriteSessionId, BoundedCanonicalSet, CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE,
    CanonicalSet, CeremonySecret, ChildTakeoverGrant, ChunkDescriptor, ChunkEncoding, ChunkKey,
    ChunkLogicalLen, ContentHash, DagPolicy, DecodeError, Decoder, DeviceId, DeviceIdentity,
    DeviceRef, DeviceStatus, DomainBootstrapBundle, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainInvitationV1, DomainRosterPage, DomainState,
    DomainTopology, DomainVisibility, ENCRYPTED_CARD_ARMOR_PREFIX, Ed25519Signature, Encoder,
    EncryptedRecoveryCard, EncryptedRecoveryCardPreview, EndpointId, GcStepOutcome, GrantAudience,
    GrantableRole, GroupId, HalError, HistorySealV1, HpkeBox, HpkeKeyPair, HpkePublicKey,
    INVITATION_ALPN, IdentityProfileId, InlinePayload, InvitationBundleV1, InvitationEntrypoint,
    InvitationId, JoinGrantLifecycle, JoinGrantSpec, JoinGrantState, KernelError, LeaseId,
    LocalNode, LocalWorkEntry, LocalWorkReason, LogParentCap, MAX_HISTORY_SEAL_CHUNKS,
    MAX_INLINE_RECORD_BYTES, MAX_INLINE_SEAL_RECORDS, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS,
    MAX_RECOVERY_HINT_BYTES, MAX_RETAINED_REFS_PER_RECORD, MIN_RECOVERY_PASSWORD_CHARS,
    MergeableParentCap, NodeError, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectLease,
    ObjectNonce, ObjectRecordCursor, ObjectRecordPageLimit, ObjectRecordQuery, OperationId,
    PAIRING_ALPN, PASSWORD_CARD_TYPE, PUBLIC_READ_ALPN, PairingBundleV1, PairingCeremonyId,
    PairingOfferV1, PhaseSecret, ProtocolProfileId, RECOVERY_ALPN, RecordBodyV1, RecordContextV1,
    RecordId, RecordPayloadV1, RecordPlaintextV1, RecordSummary, RecordSummaryPage,
    RecoveryAssistBundleV1, RecoveryCard, RecoveryCardBytes, RecoveryCardId, RecoveryCardScheme,
    RecoveryError, RecoveryHint, RecoveryMaterialBinding, RecoveryPhrase, RecoveryPublicKey,
    RecoveryWords, RefScope, RetentionPin, RetentionPinReceipt, RetentionPinRequest, RetentionRef,
    Role, RosterPageLimit, RosterPageQuery, STORAGE_VERSION_V1, SchemaVersion, SealChunkCoord,
    SealChunkCount, SignedRecordV1, SpaceId, StorageEpoch, StorageGateAction, StorageGateError,
    StorageVersionDecision, SubkeyClaimV1, SubkeyId, TakeoverProof, TipsPageLimit, TipsQuery,
    TopicId, TypeId, UserControlOp, UserControlRecordV1, UserControlSigner, UserDeviceStatus,
    UserDeviceSummary, UserId, UserIdentity, WireValue, WriteGrantId, WriteGrantSpec, WritePolicy,
    check_storage_version, decode_storage_version, derive_content_hash, derive_history_seal_root,
    encode_storage_version, evaluate_numeric_storage_gate, evaluate_storage_gate,
    open_pairing_bootstrap, seal_pairing_bootstrap, storage_gate_error_to_hal,
};
