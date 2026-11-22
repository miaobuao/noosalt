//! L3/L3.5 storage adapters (`SpaceBackend`, `SpaceResourceBackend`,
//! `LocalFsBackend`) implementing the pure L4 `space-vfs` capability traits.

pub mod local_fs;
pub mod space;
pub mod spaces;

pub use local_fs::LocalFsBackend;
pub use space::{OpenedCrdtDoc, SpaceBackend, SpaceResourceBackend, map_runtime_err};
pub use spaces::{MultiSpaceBackend, build_host_spaces_namespace};
