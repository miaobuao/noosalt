use std::fmt;
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use crate::VfsPath;

#[cfg(not(target_arch = "wasm32"))]
pub type ScopedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type ScopedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum VfsNodeKind {
    File,
    Directory,
    AppendLog,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum VfsLogReadDirection {
    #[default]
    Forward,
    Backward,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum VfsLogMutationOp {
    Edit(Vec<u8>),
    Redact,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsLogEvent {
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub subkey_id_hex: String,
    pub author_user_hex: String,
    pub storage_epoch: u64,
    pub latest_record_hex: String,
    pub active_record_hexes: Vec<String>,
    pub body: Option<Vec<u8>>,
    pub redacted: bool,
    pub has_conflict: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsLogReadPage {
    pub events: Vec<VfsLogEvent>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash, Serialize, Deserialize)]
pub enum VfsCapability {
    Read,
    Write,
    Create,
    Delete,
    List,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VfsWritePolicy {
    ManagersOnly,
    AuthorOnly,
    #[default]
    DomainEditors,
    Group([u8; 32]),
}

impl VfsWritePolicy {
    pub fn format_group_hex(group: &[u8; 32]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for &byte in group {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        out
    }

    pub fn parse_group_hex(hex: &str) -> Option<[u8; 32]> {
        let hex = hex.trim();
        if hex.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (i, slot) in bytes.iter_mut().enumerate() {
            let pair = hex.get(i * 2..i * 2 + 2)?;
            *slot = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(bytes)
    }

    pub fn to_wire(&self) -> std::borrow::Cow<'static, str> {
        match self {
            Self::ManagersOnly => std::borrow::Cow::Borrowed("managers_only"),
            Self::AuthorOnly => std::borrow::Cow::Borrowed("author_only"),
            Self::DomainEditors => std::borrow::Cow::Borrowed("domain_editors"),
            Self::Group(group) => {
                std::borrow::Cow::Owned(format!("group:{}", Self::format_group_hex(group)))
            }
        }
    }

    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim() {
            "managers_only" | "ManagersOnly" => Some(Self::ManagersOnly),
            "author_only" | "AuthorOnly" => Some(Self::AuthorOnly),
            "domain_editors" | "DomainEditors" => Some(Self::DomainEditors),
            other => other
                .strip_prefix("group:")
                .and_then(Self::parse_group_hex)
                .map(Self::Group),
        }
    }
}

impl Serialize for VfsWritePolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_wire())
    }
}

impl<'de> Deserialize<'de> for VfsWritePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid write_policy: {raw}")))
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_policy: Option<VfsWritePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsDirEntry {
    pub name: String,
    pub kind: VfsNodeKind,
    pub size: u64,
    pub readonly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_policy: Option<VfsWritePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsFileVersion {
    pub version_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub total_length: u64,
    pub parent_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsReadChunk {
    pub data: Vec<u8>,
    pub total_size: u64,
    pub eof: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsFileTip {
    pub version_hex: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VfsError {
    NotFound,
    PermissionDenied,
    ReadOnly,
    AlreadyExists,
    Conflict,
    Cancelled,
    Unsupported,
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
            Self::Conflict => f.write_str("version conflict"),
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::Unsupported => f.write_str("operation not supported"),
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

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            let bytes = self.read(path).await?;
            let total_size = bytes.len() as u64;
            let start = usize::try_from(offset)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            let end = if len == 0 {
                bytes.len()
            } else {
                start
                    .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                    .min(bytes.len())
            };
            Ok(VfsReadChunk {
                data: bytes[start..end].to_vec(),
                total_size,
                eof: end >= bytes.len(),
            })
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            if expected_version_hex.is_some() {
                return Err(VfsError::Unsupported);
            }
            self.write(path, data).await?;
            Ok(None)
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        _policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        _data: &'a [u8],
        _policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a VfsPath,
        _version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a VfsPath,
        _parent_version_hexes: &'a [String],
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn create_log<'a>(
        &'a self,
        path: &'a VfsPath,
        _flags: u8,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a VfsPath,
        _body: &'a [u8],
    ) -> ScopedFuture<'a, Result<VfsLogEvent, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a VfsPath,
        _owner_hex: &'a str,
        _nonce_hex: &'a str,
        _parent_record_hexes: &'a [String],
        _op: VfsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a VfsPath,
        _cursor: Option<&'a str>,
        _limit: u32,
        _direction: VfsLogReadDirection,
    ) -> ScopedFuture<'a, Result<VfsLogReadPage, VfsError>> {
        let _ = path;
        Box::pin(async { Err(VfsError::Unsupported) })
    }
}
