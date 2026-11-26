//! L3 Event-Driven Fabric:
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
pub mod wire;

pub use drop::{
    CustodianCoverage, DEFAULT_DROP_DISK_FLOOR_BYTES, DEFAULT_DROP_TTL_MS, DropBucketId,
    DropBucketWatermark, DropCandidate, DropCursorState, DropEnvelopeV1, DropPendingEntry,
    DropPutDecision, DropQuotaConfig, DropStoredMeta, DropStreamFrame, DropSubscribeCursor,
    DropUserEnvelopeV1, MAX_DROP_ENVELOPE_BYTES, MAX_DROP_TTL_MS, MAX_PENDING_DEP_QUEUE,
    OfflineDeliveryObligation, OfflineDeliveryState, UserDropPayloadV1, derive_domain_drop_bucket,
    derive_user_drop_bucket, drop_bucket_ack_scope, select_drop_custodians, verify_drop_put_ack,
};
pub use engine::{FabricError, FabricNode, SyncObligationEntry};
pub use facade::{
    AppendRecordRequest, ApproverPairingPhase, ApproverPairingSnapshot, AreaOfInterest,
    DomainGenesisSpec, DomainInfoSnapshot, DomainSyncPhase, DomainSyncProgressSnapshot,
    EnrolleePairingPhase, EnrolleePairingSnapshot, EphemeralMessage, EphemeralPublishRequest,
    FabricEvent, FabricFacade, FabricFuture, FabricNodeStatus, InvitationClaimPhase, OpenedRecord,
    PendingInvitationSnapshot,
};
pub use wire::{
    AckCoverageKind, DurableAckV1, EphemeralClass, GossipFrameV1, MAX_EPHEMERAL_PAYLOAD_BYTES,
    PEER_LINK_ALPN, PeerCaps, PeerLinkReq, PeerLinkResp, StorageClass, SyncResponsePayload,
    VerifiedFabricPeerLink,
};

/// All L3 peer-fabric ALPNs registered on the peripheral network driver by the composition root.
pub const FABRIC_ALPNS: [&[u8]; 4] = [PEER_LINK_ALPN, PAIRING_ALPN, INVITATION_ALPN, RECOVERY_ALPN];

// Transparent re-export of pure value types from L2.
pub use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, Argon2idParams, BaseWritePolicy, BlobChunkId,
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, BlobRef, BlobStorageStats,
    BlobWriteSessionId, CLIENT_IDENTITY_PROFILE, CLIENT_PROTOCOL_PROFILE, CanonicalSet,
    ChildTakeoverGrant, ContentHash, DagPolicy, DecodeError, Decoder, DeviceId, DeviceIdentity,
    DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1, DomainGenesisV1,
    DomainInvitationV1, DomainState, DomainVisibility, ENCRYPTED_CARD_ARMOR_PREFIX,
    Ed25519Signature, Encoder, EncryptedRecoveryCard, EncryptedRecoveryCardPreview, EndpointId,
    GcStepOutcome, GrantAudience, GroupId, HalError, HistorySealV1, HpkeBox, HpkeKeyPair,
    HpkePublicKey, INVITATION_ALPN, IdentityProfileId, InvitationBundleV1, InvitationEntrypoint,
    InvitationId, JoinGrantSpec, JoinGrantState, KernelError, LeaseId, LocalNode, LocalWorkEntry,
    MAX_HISTORY_SEAL_CHUNKS, MAX_INLINE_RECORD_BYTES, MAX_INLINE_SEAL_RECORDS, MAX_LOG_PARENTS,
    MAX_MERGEABLE_PARENTS, MAX_RECOVERY_HINT_BYTES, MAX_RETAINED_REFS_PER_RECORD,
    MIN_RECOVERY_PASSWORD_CHARS, NodeError, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectLease,
    ObjectNonce, OperationId, PAIRING_ALPN, PASSWORD_CARD_TYPE, PUBLIC_READ_ALPN, PairingBundleV1,
    PairingCeremonyId, PairingOfferV1, PhaseSecret, ProtocolProfileId, RECOVERY_ALPN, RecordBodyV1,
    RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1, RecordSummary,
    RecordSummaryPage, RecoveryAssistBundleV1, RecoveryCard, RecoveryCardBytes, RecoveryCardId,
    RecoveryError, RecoveryMaterialBinding, RecoveryPhrase, RecoveryPublicKey, RecoveryWords,
    RefScope, RetentionPin, RetentionPinReceipt, RetentionPinRequest, RetentionRef, Role,
    SchemaVersion, SignedRecordV1, SpaceId, StorageEpoch, SubkeyClaimV1, SubkeyId, TakeoverProof,
    TipsQuery, TopicId, TypeId, UserControlOp, UserControlRecordV1, UserControlSigner,
    UserDeviceSummary, UserId, UserIdentity, WireValue, WriteGrantId, WriteGrantSpec, WritePolicy,
    derive_content_hash, derive_history_seal_root, open_pairing_bootstrap, seal_pairing_bootstrap,
};
