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
    HttpByteRangeError, ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsFileTip,
    VfsFileVersion, VfsLogEvent, VfsLogEventContent, VfsLogFlags, VfsLogMutationOp,
    VfsLogReadDirection, VfsLogReadPage, VfsNodeKind, VfsReadChunk, VfsStat, VfsWritePolicy,
    VfsWriteStream, clamp_byte_range, parse_http_byte_range, resolve_http_byte_range_bounds,
};
pub use backends::{DevBackend, MemoryBackend, StaticTreeBackend};
pub use layers::{ReadOnlyBackend, SingleFileBackend, SubtreeBackend};
pub use namespace::{HandleId, MountInfo, Namespace, VfsHandleMeta, verify_mount_generation_state};
pub use path::{VfsPath, VfsSegment};
