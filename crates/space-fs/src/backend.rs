use std::fmt;
use std::future::Future;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::{FsPath, FsSegment};

#[cfg(not(target_arch = "wasm32"))]
pub type ScopedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type ScopedFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FsNodeKind {
    File,
    Directory,
    AppendLog,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum FsLogReadDirection {
    #[default]
    Forward,
    Backward,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FsLogMutationOp {
    Edit(Vec<u8>),
    Redact,
}

/// Validated creation flags for FS `AppendLog` nodes (Plan 9 `QTTMP` + `NO_COMPRESS`).
/// Rejects undefined bit patterns at construction and deserialization.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize)]
#[serde(transparent)]
pub struct FsLogFlags(u8);

impl FsLogFlags {
    pub const EMPTY: Self = Self(0);
    pub const TMP: Self = Self(0x04);
    pub const NO_COMPRESS: Self = Self(0x08);
    pub const VALID_MASK: u8 = Self::TMP.0 | Self::NO_COMPRESS.0;

    pub const fn from_bits(bits: u8) -> Result<Self, FsError> {
        if (bits & !Self::VALID_MASK) != 0 {
            return Err(FsError::Unsupported);
        }
        Ok(Self(bits))
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl<'de> Deserialize<'de> for FsLogFlags {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = u8::deserialize(deserializer)?;
        Self::from_bits(raw).map_err(serde::de::Error::custom)
    }
}

/// Mutually exclusive content state for a projected `AppendLog` event.
/// Makes redacted events carrying plaintext bodies, or active events missing bodies, unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FsLogEventContent {
    Active(Vec<u8>),
    Redacted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsLogEvent {
    pub subkey_owner_hex: String,
    pub subkey_nonce_hex: String,
    pub subkey_id_hex: String,
    pub author_user_hex: String,
    #[serde(default)]
    pub latest_causal_height: u64,
    pub latest_record_hex: String,
    pub active_record_hexes: Vec<String>,
    pub content: FsLogEventContent,
}

impl FsLogEvent {
    pub fn body(&self) -> Option<&[u8]> {
        match &self.content {
            FsLogEventContent::Active(bytes) => Some(bytes.as_slice()),
            FsLogEventContent::Redacted => None,
        }
    }

    pub const fn is_redacted(&self) -> bool {
        matches!(self.content, FsLogEventContent::Redacted)
    }

    pub fn has_conflict(&self) -> bool {
        !self.is_redacted() && self.active_record_hexes.len() > 1
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsLogReadPage {
    pub events: Vec<FsLogEvent>,
    pub next_cursor: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum FsWritePolicy {
    ManagersOnly,
    AuthorOnly,
    #[default]
    DomainEditors,
    Group([u8; 32]),
}

impl FsWritePolicy {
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

impl Serialize for FsWritePolicy {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_wire())
    }
}

impl<'de> Deserialize<'de> for FsWritePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_wire(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid write_policy: {raw}")))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsStat {
    pub path: FsPath,
    pub kind: FsNodeKind,
    pub size: u64,
    pub readonly: bool,
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_policy: Option<FsWritePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsDirEntry {
    pub name: FsSegment,
    pub kind: FsNodeKind,
    pub size: u64,
    pub readonly: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_hex: Option<String>,
    pub resource_hex: Option<String>,
    pub entry_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_policy: Option<FsWritePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_user_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsFileVersion {
    pub version_hex: String,
    pub author_user_hex: String,
    pub author_device_hex: String,
    pub total_length: u64,
    pub parent_count: u64,
    #[serde(default)]
    pub parent_version_hexes: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct FsReadChunk {
    data: Vec<u8>,
    total_size: u64,
    eof: bool,
}

impl FsReadChunk {
    pub fn new(data: Vec<u8>, total_size: u64, eof: bool) -> Result<Self, FsError> {
        if (data.len() as u64) > total_size {
            return Err(FsError::InvalidInput(
                "read chunk data length exceeds total_size".into(),
            ));
        }
        Ok(Self {
            data,
            total_size,
            eof,
        })
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    pub fn into_data(self) -> Vec<u8> {
        self.data
    }

    pub const fn total_size(&self) -> u64 {
        self.total_size
    }

    pub const fn eof(&self) -> bool {
        self.eof
    }
}

impl<'de> Deserialize<'de> for FsReadChunk {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawFsReadChunk {
            data: Vec<u8>,
            total_size: u64,
            eof: bool,
        }
        let raw = RawFsReadChunk::deserialize(deserializer)?;
        Self::new(raw.data, raw.total_size, raw.eof).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsFileTip {
    pub version_hex: String,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FsError {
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
    VersionTooNew {
        found: Option<NonZeroU64>,
        supported: NonZeroU64,
    },
    Backend(String),
}

impl fmt::Display for FsError {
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
            Self::SessionInvalidated => f.write_str("fs session invalidated"),
            Self::MissingObject => f.write_str("encrypted file blocks are still syncing"),
            Self::VersionTooNew { found, supported } => match found {
                Some(v) => write!(
                    f,
                    "storage version {v} is newer than supported version {supported}"
                ),
                None => write!(
                    f,
                    "storage version is newer than supported version {supported}"
                ),
            },
            Self::Backend(msg) => write!(f, "fs backend error: {msg}"),
        }
    }
}

impl std::error::Error for FsError {}

/// Event emitted by an [`FsBackend`] when a watched relative path changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsBackendWatchEvent {
    /// Path relative to the backend root (rebased onto `mount_point` by [`crate::Namespace`]).
    pub rel_path: FsPath,
    /// True when intermediate notifications were dropped and watchers must re-read state.
    pub lagged: bool,
}

/// Non-blocking callback sink receiving backend-originated watch events.
pub type FsWatchCallback = Arc<dyn Fn(FsBackendWatchEvent) + Send + Sync>;

/// RAII handle representing an active watch subscription inside an [`FsBackend`].
/// Dropping the guard immediately unregisters the watcher from the backend.
pub trait FsWatchGuard: Send + Sync {
    /// Returns `false` once the backend has invalidated this watch (for example,
    /// after a dynamic capability revocation inside a synthetic backend).
    fn is_alive(&self) -> bool {
        true
    }
}

/// Streaming write handle returned by [`FsBackend::begin_write_stream`].
///
/// Consumes `Box<Self>` on [`Self::commit`] or [`Self::abort`] so a stream can never
/// be double-committed or reused after abort.
pub trait FsWriteStream: Send + Sync {
    fn write_chunk<'a>(
        &'a mut self,
        offset: u64,
        chunk: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>>;
    fn commit(self: Box<Self>) -> ScopedFuture<'static, Result<Option<String>, FsError>>;
    fn abort(self: Box<Self>) -> ScopedFuture<'static, Result<(), FsError>>;
}

/// Pure, overflow-free `u64` byte-range clamping shared by bounded FS readers.
///
/// Returns `(start, end_exclusive, eof)` satisfying:
/// - `start <= end_exclusive <= total_size`
/// - `len > 0 ==> end_exclusive - start <= len`
/// - `eof == (end_exclusive >= total_size)`
pub const fn clamp_byte_range(total_size: u64, offset: u64, len: u64) -> (u64, u64, bool) {
    let start = if offset > total_size {
        total_size
    } else {
        offset
    };
    let end = if len == 0 {
        total_size
    } else {
        let candidate = start.saturating_add(len);
        if candidate > total_size {
            total_size
        } else {
            candidate
        }
    };
    (start, end, end >= total_size)
}

/// Error returned when an HTTP `Range: bytes=...` header is malformed or unsatisfiable (`416`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HttpByteRangeError;

/// Pure, overflow-free HTTP `Range: bytes=...` numeric resolver for `(total_size, start, end)`.
///
/// Guarantees `start <= end < total_size` and `(end - start) < total_size` on `Ok`.
pub const fn resolve_http_byte_range_bounds(
    total_size: u64,
    start_opt: Option<u64>,
    end_opt: Option<u64>,
) -> Result<(u64, u64), HttpByteRangeError> {
    if total_size == 0 {
        return Err(HttpByteRangeError);
    }
    let last = total_size - 1;
    match (start_opt, end_opt) {
        (None, Some(suffix)) => {
            if suffix == 0 {
                return Err(HttpByteRangeError);
            }
            let start = total_size.saturating_sub(suffix);
            Ok((start, last))
        }
        (Some(start), None) => {
            if start >= total_size {
                return Err(HttpByteRangeError);
            }
            Ok((start, last))
        }
        (Some(start), Some(end)) => {
            if start >= total_size || end < start {
                return Err(HttpByteRangeError);
            }
            let clamped_end = if end > last { last } else { end };
            Ok((start, clamped_end))
        }
        (None, None) => Err(HttpByteRangeError),
    }
}

/// Parses a single HTTP `Range: bytes=...` header value against `total_size`.
///
/// Returns `Ok(None)` for non-bytes or multi-range headers (caller serves 200 full body),
/// `Ok(Some((start, end)))` with `start <= end < total_size` for a valid single range,
/// or `Err(HttpByteRangeError)` for unsatisfiable/malformed ranges (`416 Range Not Satisfiable`).
pub fn parse_http_byte_range(
    header_value: &str,
    total_size: u64,
) -> Result<Option<(u64, u64)>, HttpByteRangeError> {
    if total_size == 0 {
        return Err(HttpByteRangeError);
    }
    let trimmed = header_value.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        return Ok(None);
    }
    let Some((start_raw, end_raw)) = spec.split_once('-') else {
        return Err(HttpByteRangeError);
    };
    let start_s = start_raw.trim();
    let end_s = end_raw.trim();
    let start_opt = if start_s.is_empty() {
        None
    } else {
        Some(start_s.parse::<u64>().map_err(|_| HttpByteRangeError)?)
    };
    let end_opt = if end_s.is_empty() {
        None
    } else {
        Some(end_s.parse::<u64>().map_err(|_| HttpByteRangeError)?)
    };
    resolve_http_byte_range_bounds(total_size, start_opt, end_opt).map(Some)
}

pub trait FsBackend: Send + Sync {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>>;
    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>>;
    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>>;
    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>>;
    fn mkdir<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>>;
    fn remove<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>>;
    fn rename<'a>(
        &'a self,
        from: &'a FsPath,
        to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>>;

    /// Bounded range read (`[offset .. offset + len)`). Required on every backend so no
    /// implementation can silently fall back to loading an entire file into memory.
    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>>;

    /// Opens a bounded-memory streaming write session directly against the underlying backend
    /// when supported (returning `Ok(None)` for small in-memory/KV backends that use buffered
    /// single-shot writes).
    fn begin_write_stream<'a>(
        &'a self,
        path: &'a FsPath,
        _expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn FsWriteStream>>, FsError>> {
        let _ = path;
        Box::pin(async { Ok(None) })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            if expected_version_hex.is_some() {
                return Err(FsError::Unsupported);
            }
            self.write(path, data).await?;
            Ok(None)
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        _policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        _data: &'a [u8],
        _policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileVersion>, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileTip>, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a FsPath,
        _version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Bounded range read (`[offset .. offset + len)`) pinned to a specific immutable file
    /// version (`version_hex`). Backends without versioned snapshots return `Unsupported`.
    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        _version_hex: &'a str,
        _offset: u64,
        _len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a FsPath,
        _parent_version_hexes: &'a [String],
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn create_log<'a>(
        &'a self,
        path: &'a FsPath,
        _flags: FsLogFlags,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn create_log_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        _flags: FsLogFlags,
        _policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a FsPath,
        _body: &'a [u8],
    ) -> ScopedFuture<'a, Result<FsLogEvent, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a FsPath,
        _owner_hex: &'a str,
        _nonce_hex: &'a str,
        _parent_record_hexes: &'a [String],
        _op: FsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a FsPath,
        _cursor: Option<&'a str>,
        _limit: u32,
        _direction: FsLogReadDirection,
    ) -> ScopedFuture<'a, Result<FsLogReadPage, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }

    /// Subscribes to change notifications for `path` (and descendants when `recursive` is true).
    ///
    /// Backends that do not expose direct path-change notifications return `Err(FsError::Unsupported)`.
    /// Dropping the returned guard immediately unregisters the subscription.
    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        _recursive: bool,
        _on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        let _ = path;
        Box::pin(async { Err(FsError::Unsupported) })
    }
}
