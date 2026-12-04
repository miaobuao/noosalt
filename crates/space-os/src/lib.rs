//! L4 Space OS:
//! - Strictly depends ONLY on L3 `peer-fabric` and L4 contract `space-fs`.
//! - Internal unidirectional module isolation: `projectors` -> `fs` -> `runtime_services`.
//! - Three deterministic Type Projectors (`core.file@1`, `core.dir@1`, `core.log@1`),
//!   unified Plan 9 9P Capability FS (`File | Dir | AppendLog + TMP`), and general `/srv` bus
//!   (`fs`, `domains`, `pubsub`). Zero single-app privileged code.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod fs;
pub mod projectors;
pub mod runtime_services;

#[cfg(kani)]
mod kani_proofs;

pub use fs::SchemaVersionV1;
pub use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BlindAccessTokenPair, BlindClientRoutingPolicy,
    BlindCustodianAccessPolicy, BlindCustodianPolicy, BlindCustodianStats, BlobCompressionPolicy,
    BlobCompressionPreset, BlobCompressionV1, BlobRef, BoundedCanonicalSet, CanonicalSet,
    DagPolicy, DedicatedBlindNodeConfig, DeviceRef, DomainControlId, DomainControlOp,
    DomainGenesisSpec, EndpointId, EphemeralChannel, EphemeralClass, EphemeralMessage,
    EphemeralPayload, EphemeralPublishRequest, EphemeralTarget, FabricCeremonies, FabricDataPlane,
    FabricError, FabricEvent, FabricFacade, FabricStorageAdmin, GrantableRole, GroupId,
    InlinePayload, LocalWorkReason, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectScope, RecordId,
    RecordSummaryPage, RetentionRef, Role, SubkeyClaimV1, SubkeyId, TipsPageLimit, TipsQuery,
    TypeId, UserId, WritePolicy,
};
pub use projectors::{
    DirEntryName, DirEntryView, DirOpV1, DirProjection, FileContentView, FileProjection,
    LogEventContent, LogEventView, LogPayloadV1, LogProjection, LogSubkeyReducer, NodeFlags,
    NodeKind, TYPE_CORE_DIR, TYPE_CORE_FILE, TYPE_CORE_LOG, project_dir, project_file, project_log,
};
pub use runtime_services::{SpaceHandle, SpaceOs, SpaceOsError};
