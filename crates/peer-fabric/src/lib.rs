//! L3 Event-Driven Fabric:
//! - Strictly depends ONLY on L2 `node-substrate` (zero `iroh`, `rusqlite`, `web-sys`,
//!   zero direct imports of L1/L0).
//! - Plane A: E2EE Gossip Pub/Sub (`RecordPush`, `StateDigest`, `Ephemeral::{Presence, EditDelta}`).
//! - Plane B: Authenticated `PeerLink` (`Sync` + `Fetch`), durable `SyncObligation`,
//!   `DurableAckV1`, and Shared AOI intersection $S$ convergence caching.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod engine;
pub mod facade;
pub mod wire;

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
    AcceptOutcome, AccessDomainId, BaseWritePolicy, BlobChunkId, BlobCompressionPolicy,
    BlobCompressionPreset, BlobCompressionV1, BlobRef, BlobStorageStats, BlobWriteSessionId,
    CanonicalSet, CommittedAckRootEntry, ContentHash, DagPolicy, DecodeError, Decoder, DeviceId,
    DeviceIdentity, DeviceRef, DomainControlId, DomainControlOp, DomainControlRecordV1,
    DomainGenesisV1, DomainState, DomainVisibility, Ed25519Signature, Encoder, EndpointId,
    GcStepOutcome, GroupId, KernelError, LocalNode, LocalWorkEntry, MAX_INLINE_RECORD_BYTES,
    MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, NodeError, ObjectFlags,
    ObjectGenesisV1, ObjectId, ObjectNonce, PeerCaps, PhaseSecret, RecordBodyV1, RecordContextV1,
    RecordId, RecordPayloadV1, RecordPlaintextV1, RecordSummary, RecordSummaryPage, RefScope,
    RetentionRef, Role, SchemaVersion, SignedRecordV1, StorageClass, StorageEpoch, SubkeyClaimV1,
    SubkeyId, TipsQuery, TopicId, TypeId, UserControlOp, UserControlRecordV1, UserId, UserIdentity,
    WireValue, WriteGrantId, WriteGrantSpec, WritePolicy, derive_content_hash,
};
