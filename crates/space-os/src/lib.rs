//! L4 Space OS:
//! - Strictly depends ONLY on L3 `peer-fabric` and L4 contract `space-vfs`.
//! - Internal unidirectional module isolation: `projectors` -> `vfs` -> `runtime_services`.
//! - Three deterministic Type Projectors (`core.file@1`, `core.dir@1`, `core.log@1`),
//!   unified Plan 9 9P Capability VFS (`File | Dir | AppendLog + TMP`), and general `/srv` bus
//!   (`vfs`, `domains`, `pubsub`). Zero single-app privileged code.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod projectors;
pub mod runtime_services;
pub mod vfs;

#[cfg(kani)]
mod kani_proofs;

pub use peer_fabric::{
    AccessDomainId, BaseWritePolicy, BlobCompressionPolicy, BlobCompressionPreset,
    BlobCompressionV1, BlobRef, BoundedCanonicalSet, CanonicalSet, ChildTakeoverGrant, DagPolicy,
    DeviceRef, DomainControlId, DomainControlOp, DomainGenesisSpec, DomainVisibility,
    EphemeralChannel, EphemeralClass, EphemeralMessage, EphemeralPayload, EphemeralPublishRequest,
    EphemeralTarget, FabricError, FabricEvent, FabricFacade, GrantableRole, GroupId, InlinePayload,
    LocalWorkReason, ObjectFlags, ObjectGenesisV1, ObjectId, ObjectScope, RecordId,
    RecordSummaryPage, RetentionRef, Role, StorageEpoch, SubkeyClaimV1, SubkeyId, TakeoverProof,
    TipsPageLimit, TipsQuery, TypeId, UserId, WritePolicy,
};
pub use projectors::{
    DirEntryName, DirEntryView, DirOpV1, DirProjection, FileContentView, FileProjection,
    LogEventContent, LogEventView, LogMutationOp, LogPayloadV1, LogProjection, NodeFlags, NodeKind,
    SpaceName, TYPE_CORE_DIR, TYPE_CORE_FILE, TYPE_CORE_LOG, project_dir, project_file,
    project_log,
};
pub use runtime_services::{SpaceHandle, SpaceOs, SpaceOsError};
pub use vfs::{MountSpec, ProcessNamespace, SchemaVersionV1, SpaceVfs, VfsNodeStat};
