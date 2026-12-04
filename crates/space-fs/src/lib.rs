//! Pure L4 Plan 9 style 9P capability namespace (`/sys`, `/local`, `/space`,
//! `/open`, `/var`, `/dev`) and layer/in-memory backends.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod backend;
pub mod backends;
pub mod layers;
pub mod namespace;
pub mod path;

pub use backend::{
    FsBackend, FsBackendWatchEvent, FsDirEntry, FsError, FsFileTip, FsFileVersion, FsLogEvent,
    FsLogEventContent, FsLogFlags, FsLogMutationOp, FsLogReadDirection, FsLogReadPage, FsNodeKind,
    FsReadChunk, FsStat, FsWatchCallback, FsWatchGuard, FsWritePolicy, FsWriteStream,
    HttpByteRangeError, ScopedFuture, clamp_byte_range, parse_http_byte_range,
    resolve_http_byte_range_bounds,
};
pub use backends::{DevBackend, MemoryBackend, StaticTreeBackend};
pub use layers::{ReadOnlyBackend, SingleFileBackend, SubtreeBackend};
pub use namespace::{
    FsHandleMeta, HandleId, MountInfo, Namespace, NamespaceWatchHandle,
    verify_mount_generation_state,
};
pub use path::{FsPath, FsSegment};
