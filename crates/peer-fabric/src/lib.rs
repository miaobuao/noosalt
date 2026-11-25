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
    AppendRecordRequest, AreaOfInterest, DomainGenesisSpec, EphemeralMessage,
    EphemeralPublishRequest, FabricEvent, FabricFacade, FabricFuture, OpenedRecord,
};
pub use wire::{
    AckCoverageKind, DurableAckV1, EphemeralClass, GossipFrameV1, PEER_LINK_ALPN, PeerLinkReq,
    PeerLinkResp, SyncResponsePayload,
};

// Transparent re-export of pure value types from L2.
pub use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobChunkId,
    BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, BlobRef, BlobStorageStats,
    BlobWriteSessionId, CanonicalSet, ChildTakeoverGrant, ContentHash, DagPolicy, DecodeError,
    Decoder, DeviceId, DeviceIdentity, DeviceRef, DomainControlId, DomainControlOp,
    DomainControlRecordV1, DomainGenesisV1, DomainState, DomainVisibility, Ed25519Signature,
    Encoder, EndpointId, GcStepOutcome, GroupId, HpkeBox, HpkeKeyPair, HpkePublicKey, KernelError,
    LeaseId, LocalNode, LocalWorkEntry, MAX_INLINE_RECORD_BYTES, MAX_LOG_PARENTS,
    MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, NodeError, ObjectFlags, ObjectGenesisV1,
    ObjectId, ObjectLease, ObjectNonce, PeerCaps, PhaseSecret, RecordBodyV1, RecordContextV1,
    RecordId, RecordPayloadV1, RecordPlaintextV1, RecordSummary, RecordSummaryPage, RefScope,
    RetentionPin, RetentionPinReceipt, RetentionPinRequest, RetentionRef, Role, SchemaVersion,
    SignedRecordV1, StorageClass, StorageEpoch, SubkeyClaimV1, SubkeyId, TakeoverProof, TipsQuery,
    TopicId, TypeId, UserControlOp, UserControlRecordV1, UserId, UserIdentity, WireValue,
    WriteGrantId, WriteGrantSpec, WritePolicy, derive_content_hash,
};
