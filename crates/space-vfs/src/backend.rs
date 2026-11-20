use std::fmt;

use net_transport::ScopedFuture;
use serde::{Deserialize, Serialize};

use crate::VfsPath;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum VfsNodeKind {
    File,
    Directory,
    CrdtDoc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum VfsCapability {
    Read,
    Write,
    Create,
    Delete,
    List,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsStat {
    pub path: VfsPath,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsDirEntry {
    pub name: String,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsFileVersion {
    pub version_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub total_length: u64,
    pub parent_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VfsError {
    NotFound,
    PermissionDenied,
    ReadOnly,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    InvalidPath,
    InvalidInput(String),
    SessionInvalidated,
    MissingObject,
    Backend(String),
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("path not found"),
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::ReadOnly => f.write_str("read-only filesystem"),
            Self::AlreadyExists => f.write_str("entry already exists"),
            Self::NotADirectory => f.write_str("not a directory"),
            Self::IsADirectory => f.write_str("is a directory"),
            Self::InvalidPath => f.write_str("invalid virtual path"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::SessionInvalidated => f.write_str("vfs session invalidated"),
            Self::MissingObject => f.write_str("encrypted file blocks are still syncing"),
            Self::Backend(msg) => write!(f, "vfs backend error: {msg}"),
        }
    }
}

impl std::error::Error for VfsError {}

pub trait VfsBackend: Send + Sync {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>>;
    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>>;
    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>>;
    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>>;
    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>>;
    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>>;
    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>>;
}
