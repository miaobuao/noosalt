//! Pure L4 Plan 9 style 9P capability namespace (`/sys`, `/local`, `/space`,
//! `/open`, `/var`, `/dev`) and storage/layer backends.

pub mod backend;
pub mod backends;
pub mod layers;
pub mod namespace;
pub mod path;

pub use backend::{
    VfsBackend, VfsCapability, VfsDirEntry, VfsError, VfsFileVersion, VfsNodeKind, VfsStat,
};
pub use backends::{DevBackend, LocalFsBackend, MemoryBackend, SpaceBackend, StaticTreeBackend};
pub use layers::{ReadOnlyBackend, SingleFileBackend, SubtreeBackend};
pub use namespace::{HandleId, MountInfo, Namespace};
pub use path::VfsPath;
