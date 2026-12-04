use std::sync::Arc;

use crate::{
    FsBackend, FsBackendWatchEvent, FsDirEntry, FsError, FsFileTip, FsFileVersion, FsLogEvent,
    FsLogFlags, FsLogMutationOp, FsLogReadDirection, FsLogReadPage, FsNodeKind, FsPath,
    FsReadChunk, FsSegment, FsStat, FsWatchCallback, FsWatchGuard, FsWritePolicy, FsWriteStream,
    ScopedFuture,
};

/// Enforces strict read-only semantics on any underlying backend.
pub struct ReadOnlyBackend {
    inner: Arc<dyn FsBackend>,
}

impl ReadOnlyBackend {
    pub fn new(inner: Arc<dyn FsBackend>) -> Self {
        Self { inner }
    }
}

impl FsBackend for ReadOnlyBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            let mut st = self.inner.stat(path).await?;
            st.readonly = true;
            Ok(st)
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            let mut items = self.inner.readdir(path).await?;
            for item in &mut items {
                item.readonly = true;
            }
            Ok(items)
        })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        self.inner.read(path)
    }

    fn write<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        self.inner.read_range(path, offset, len)
    }

    fn begin_write_stream<'a>(
        &'a self,
        _path: &'a FsPath,
        _expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn FsWriteStream>>, FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn write_cas<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
        _expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        _path: &'a FsPath,
        _policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn write_with_policy<'a>(
        &'a self,
        _path: &'a FsPath,
        _data: &'a [u8],
        _policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileVersion>, FsError>> {
        self.inner.file_history(path)
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileTip>, FsError>> {
        self.inner.read_tips(path)
    }

    fn read_version<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        self.inner.read_version(path, version_hex)
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        self.inner
            .read_version_range(path, version_hex, offset, len)
    }

    fn merge_write<'a>(
        &'a self,
        _path: &'a FsPath,
        _parent_version_hexes: &'a [String],
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn create_log<'a>(
        &'a self,
        _path: &'a FsPath,
        _flags: FsLogFlags,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn create_log_with_policy<'a>(
        &'a self,
        _path: &'a FsPath,
        _flags: FsLogFlags,
        _policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn append_log<'a>(
        &'a self,
        _path: &'a FsPath,
        _body: &'a [u8],
    ) -> ScopedFuture<'a, Result<FsLogEvent, FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn mutate_log<'a>(
        &'a self,
        _path: &'a FsPath,
        _owner_hex: &'a str,
        _nonce_hex: &'a str,
        _parent_record_hexes: &'a [String],
        _op: FsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a FsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: FsLogReadDirection,
    ) -> ScopedFuture<'a, Result<FsLogReadPage, FsError>> {
        self.inner.read_log(path, cursor, limit, direction)
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        self.inner.watch(path, recursive, on_event)
    }
}

/// Jails all operations beneath a fixed root prefix in the wrapped backend.
/// Because relative paths undergo `FsPath` validation before rebase, escaping
/// above `root` is structurally impossible.
pub struct SubtreeBackend {
    inner: Arc<dyn FsBackend>,
    root: FsPath,
}

#[inline]
const fn is_strict_subtree_mutation_target(rel_bytes: &[u8]) -> bool {
    !(rel_bytes.len() == 1 && rel_bytes[0] == b'/')
}

#[inline]
fn ensure_subtree_mutation_target(path: &FsPath) -> Result<(), FsError> {
    if !is_strict_subtree_mutation_target(path.as_str().as_bytes()) {
        return Err(FsError::PermissionDenied);
    }
    Ok(())
}

#[inline]
fn ensure_subtree_rename_targets(from: &FsPath, to: &FsPath) -> Result<(), FsError> {
    ensure_subtree_mutation_target(from)?;
    ensure_subtree_mutation_target(to)?;
    Ok(())
}

impl SubtreeBackend {
    pub fn new(inner: Arc<dyn FsBackend>, root: FsPath) -> Self {
        Self { inner, root }
    }

    fn translate(&self, rel: &FsPath) -> FsPath {
        self.root.join_path(rel)
    }
}

impl FsBackend for SubtreeBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            let mut st = self.inner.stat(&full).await?;
            st.path = path.clone();
            Ok(st)
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.readdir(&full).await
        })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read(&full).await
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner.write(&full, data).await
        })
    }

    fn mkdir<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner.mkdir(&full).await
        })
    }

    fn remove<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner.remove(&full).await
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a FsPath,
        to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            ensure_subtree_rename_targets(from, to)?;
            let full_from = self.translate(from);
            let full_to = self.translate(to);
            self.inner.rename(&full_from, &full_to).await
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_range(&full, offset, len).await
        })
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a FsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn FsWriteStream>>, FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner
                .begin_write_stream(&full, expected_version_hex)
                .await
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner
                .write_cas(&full, data, expected_version_hex)
                .await
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner.mkdir_with_policy(&full, policy).await
        })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner.write_with_policy(&full, data, policy).await
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileVersion>, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.file_history(&full).await
        })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileTip>, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_tips(&full).await
        })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_version(&full, version_hex).await
        })
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner
                .read_version_range(&full, version_hex, offset, len)
                .await
        })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a FsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner
                .merge_write(&full, parent_version_hexes, data)
                .await
        })
    }

    fn create_log<'a>(
        &'a self,
        path: &'a FsPath,
        flags: FsLogFlags,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner.create_log(&full, flags).await
        })
    }

    fn create_log_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        flags: FsLogFlags,
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner
                .create_log_with_policy(&full, flags, policy)
                .await
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a FsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<FsLogEvent, FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner.append_log(&full, body).await
        })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a FsPath,
        owner_hex: &'a str,
        nonce_hex: &'a str,
        parent_record_hexes: &'a [String],
        op: FsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, FsError>> {
        Box::pin(async move {
            ensure_subtree_mutation_target(path)?;
            let full = self.translate(path);
            self.inner
                .mutate_log(&full, owner_hex, nonce_hex, parent_record_hexes, op)
                .await
        })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a FsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: FsLogReadDirection,
    ) -> ScopedFuture<'a, Result<FsLogReadPage, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_log(&full, cursor, limit, direction).await
        })
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            let root = self.root.clone();
            let wrapped: FsWatchCallback = Arc::new(move |ev: FsBackendWatchEvent| {
                if let Some(stripped) = ev.rel_path.strip_prefix(&root) {
                    on_event(FsBackendWatchEvent {
                        rel_path: stripped,
                        lagged: ev.lagged,
                    });
                }
            });
            self.inner.watch(&full, recursive, wrapped).await
        })
    }
}

/// Virtual 1-file capability directory bound to one explicit target file inside
/// an underlying backend. Mountable at `/open/<handle_id>` so a sandboxed
/// process can read/write `<file_name>` using ordinary path operations without
/// receiving directory traversal or sibling visibility in the host Space.
pub struct SingleFileBackend {
    inner: Arc<dyn FsBackend>,
    target_path: FsPath,
    file_name: FsSegment,
    writable: bool,
}

impl SingleFileBackend {
    pub fn new(
        inner: Arc<dyn FsBackend>,
        target_path: FsPath,
        file_name: impl AsRef<str>,
        writable: bool,
    ) -> Result<Self, FsError> {
        if target_path.is_root() {
            return Err(FsError::InvalidPath);
        }
        let file_name = FsSegment::parse(file_name.as_ref())?;
        Ok(Self {
            inner,
            target_path,
            file_name,
            writable,
        })
    }

    fn matches_file(&self, rel: &FsPath) -> bool {
        !rel.is_root()
            && rel.segments().count() == 1
            && rel.segments().next() == Some(self.file_name.as_str())
    }
}

impl FsBackend for SingleFileBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Ok(FsStat {
                    path: FsPath::root(),
                    kind: FsNodeKind::Directory,
                    size: 0,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                });
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let mut st = self.inner.stat(&self.target_path).await?;
            st.path = path.clone();
            if !self.writable {
                st.readonly = true;
            }
            Ok(st)
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            if self.matches_file(path) {
                return Err(FsError::NotADirectory);
            }
            if !path.is_root() {
                return Err(FsError::NotFound);
            }
            let entry = match self.inner.stat(&self.target_path).await {
                Ok(st) => FsDirEntry {
                    name: self.file_name.clone(),
                    kind: st.kind,
                    size: st.size,
                    readonly: !self.writable || st.readonly,
                    version_hex: st.version_hex,
                    resource_hex: st.resource_hex,
                    entry_hex: st.entry_hex,
                    write_policy: st.write_policy,
                    creator_user_hex: st.creator_user_hex,
                },
                Err(FsError::MissingObject) => FsDirEntry {
                    name: self.file_name.clone(),
                    kind: FsNodeKind::File,
                    size: 0,
                    readonly: !self.writable,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
                Err(FsError::NotFound) if self.writable => {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            };
            Ok(vec![entry])
        })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            self.inner.read(&self.target_path).await
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            self.inner.write(&self.target_path, data).await
        })
    }

    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            self.inner.read_range(&self.target_path, offset, len).await
        })
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a FsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn FsWriteStream>>, FsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            self.inner
                .begin_write_stream(&self.target_path, expected_version_hex)
                .await
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            self.inner
                .write_cas(&self.target_path, data, expected_version_hex)
                .await
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        _path: &'a FsPath,
        _policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::PermissionDenied) })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a FsPath,
        data: &'a [u8],
        policy: FsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            self.inner
                .write_with_policy(&self.target_path, data, policy)
                .await
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileVersion>, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            self.inner.file_history(&self.target_path).await
        })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsFileTip>, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            self.inner.read_tips(&self.target_path).await
        })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            self.inner
                .read_version(&self.target_path, version_hex)
                .await
        })
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a FsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            self.inner
                .read_version_range(&self.target_path, version_hex, offset, len)
                .await
        })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a FsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, FsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            self.inner
                .merge_write(&self.target_path, parent_version_hexes, data)
                .await
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a FsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<FsLogEvent, FsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            self.inner.append_log(&self.target_path, body).await
        })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a FsPath,
        owner_hex: &'a str,
        nonce_hex: &'a str,
        parent_record_hexes: &'a [String],
        op: FsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, FsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(FsError::ReadOnly);
            }
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::PermissionDenied);
            }
            self.inner
                .mutate_log(
                    &self.target_path,
                    owner_hex,
                    nonce_hex,
                    parent_record_hexes,
                    op,
                )
                .await
        })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a FsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: FsLogReadDirection,
    ) -> ScopedFuture<'a, Result<FsLogReadPage, FsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(FsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            self.inner
                .read_log(&self.target_path, cursor, limit, direction)
                .await
        })
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        _recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        Box::pin(async move {
            if !path.is_root() && !self.matches_file(path) {
                return Err(FsError::NotFound);
            }
            let visible_path = FsPath::root().join(&self.file_name)?;
            let wrapped: FsWatchCallback = Arc::new(move |ev: FsBackendWatchEvent| {
                on_event(FsBackendWatchEvent {
                    rel_path: visible_path.clone(),
                    lagged: ev.lagged,
                });
            });
            self.inner.watch(&self.target_path, false, wrapped).await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{FsBackend, FsError, FsNodeKind, FsPath, MemoryBackend, StaticTreeBackend};

    use super::{SingleFileBackend, SubtreeBackend};

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn single_file_backend_isolates_siblings_and_enforces_writability() {
        let mem = Arc::new(MemoryBackend::new());
        mem.mkdir(&FsPath::parse("/docs").unwrap()).await.unwrap();
        mem.write(&FsPath::parse("/docs/target.txt").unwrap(), b"hello")
            .await
            .unwrap();
        mem.write(&FsPath::parse("/docs/secret.txt").unwrap(), b"top-secret")
            .await
            .unwrap();

        let ro = SingleFileBackend::new(
            mem.clone(),
            FsPath::parse("/docs/target.txt").unwrap(),
            "target.txt",
            false,
        )
        .unwrap();
        assert_eq!(
            SingleFileBackend::new(mem.clone(), FsPath::root(), "target.txt", false).err(),
            Some(FsError::InvalidPath)
        );
        assert_eq!(
            SingleFileBackend::new(
                mem.clone(),
                FsPath::parse("/docs/target.txt").unwrap(),
                "../escape",
                false,
            )
            .err(),
            Some(FsError::InvalidPath)
        );
        let root_items = ro.readdir(&FsPath::root()).await.unwrap();
        assert_eq!(root_items.len(), 1);
        assert_eq!(root_items[0].name, "target.txt");
        assert!(root_items[0].readonly);
        assert_eq!(
            ro.read(&FsPath::parse("/target.txt").unwrap())
                .await
                .unwrap(),
            b"hello"
        );
        assert_eq!(
            ro.read(&FsPath::parse("/secret.txt").unwrap()).await,
            Err(FsError::NotFound)
        );
        assert_eq!(
            ro.write(&FsPath::parse("/target.txt").unwrap(), b"x").await,
            Err(FsError::ReadOnly)
        );

        let rw = SingleFileBackend::new(
            mem.clone(),
            FsPath::parse("/docs/target.txt").unwrap(),
            "target.txt",
            true,
        )
        .unwrap();
        rw.write(&FsPath::parse("/target.txt").unwrap(), b"updated")
            .await
            .unwrap();
        assert_eq!(
            mem.read(&FsPath::parse("/docs/target.txt").unwrap())
                .await
                .unwrap(),
            b"updated"
        );
        assert_eq!(
            rw.write(&FsPath::parse("/other.txt").unwrap(), b"nope")
                .await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            rw.remove(&FsPath::parse("/target.txt").unwrap()).await,
            Err(FsError::PermissionDenied)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn static_tree_and_subtree_work_without_embedded_assets() {
        let tree = Arc::new(
            StaticTreeBackend::from_assets(&[
                ("/apps/demo/package.json", b"{}" as &[u8]),
                ("/sdk/spacekernel.js", b"console.log(1)"),
            ])
            .unwrap(),
        );
        let apps = tree
            .readdir(&FsPath::parse("/apps").unwrap())
            .await
            .unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "demo");
        assert_eq!(apps[0].kind, FsNodeKind::Directory);
        let sub = SubtreeBackend::new(tree, FsPath::parse("/apps/demo").unwrap());
        assert_eq!(
            sub.read(&FsPath::parse("/package.json").unwrap())
                .await
                .unwrap(),
            b"{}"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn memory_and_layer_backends_preserve_and_enforce_write_policies() {
        use crate::{FsWritePolicy, Namespace};

        assert_eq!(
            serde_json::to_string(&FsWritePolicy::ManagersOnly).unwrap(),
            "\"managers_only\""
        );
        assert_eq!(
            serde_json::from_str::<FsWritePolicy>("\"author_only\"").unwrap(),
            FsWritePolicy::AuthorOnly
        );
        assert_eq!(
            serde_json::from_str::<FsWritePolicy>("\"domain_editors\"").unwrap(),
            FsWritePolicy::DomainEditors
        );
        let group_bytes = [0xab; 32];
        let group_policy = FsWritePolicy::Group(group_bytes);
        let wire = serde_json::to_string(&group_policy).unwrap();
        assert_eq!(wire, format!("\"group:{}\"", "ab".repeat(32)));
        assert_eq!(
            serde_json::from_str::<FsWritePolicy>(&wire).unwrap(),
            group_policy
        );
        assert!(serde_json::from_str::<FsWritePolicy>("\"group:short\"").is_err());
        assert!(serde_json::from_str::<FsWritePolicy>("\"group:zzzz\"").is_err());

        let mem = Arc::new(MemoryBackend::new());
        assert_eq!(
            mem.stat(&FsPath::root()).await.unwrap().write_policy,
            Some(FsWritePolicy::DomainEditors)
        );

        mem.mkdir_with_policy(
            &FsPath::parse("/apps").unwrap(),
            FsWritePolicy::ManagersOnly,
        )
        .await
        .unwrap();
        mem.mkdir(&FsPath::parse("/apps/custom").unwrap())
            .await
            .unwrap();
        mem.write(&FsPath::parse("/apps/custom/index.html").unwrap(), b"v1")
            .await
            .unwrap();

        assert_eq!(
            mem.stat(&FsPath::parse("/apps/custom/index.html").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(FsWritePolicy::ManagersOnly)
        );
        assert_eq!(
            mem.write_with_policy(
                &FsPath::parse("/apps/custom/index.html").unwrap(),
                b"v2",
                FsWritePolicy::DomainEditors,
            )
            .await,
            Err(FsError::PermissionDenied)
        );
        mem.write_with_policy(
            &FsPath::parse("/apps/custom/index.html").unwrap(),
            b"v2",
            FsWritePolicy::ManagersOnly,
        )
        .await
        .unwrap();
        assert_eq!(
            mem.read(&FsPath::parse("/apps/custom/index.html").unwrap())
                .await
                .unwrap(),
            b"v2"
        );

        mem.rename(
            &FsPath::parse("/apps/custom").unwrap(),
            &FsPath::parse("/apps/moved").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            mem.stat(&FsPath::parse("/apps/moved/index.html").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(FsWritePolicy::ManagersOnly)
        );

        let sub = SubtreeBackend::new(mem.clone(), FsPath::parse("/apps").unwrap());
        sub.mkdir(&FsPath::parse("/sub-inherited").unwrap())
            .await
            .unwrap();
        assert_eq!(
            sub.stat(&FsPath::parse("/sub-inherited").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(FsWritePolicy::ManagersOnly)
        );

        let single = SingleFileBackend::new(
            mem.clone(),
            FsPath::parse("/apps/moved/index.html").unwrap(),
            "index.html",
            true,
        )
        .unwrap();
        assert_eq!(
            single
                .stat(&FsPath::parse("/index.html").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(FsWritePolicy::ManagersOnly)
        );
        assert_eq!(
            single
                .write_with_policy(
                    &FsPath::parse("/index.html").unwrap(),
                    b"bad",
                    FsWritePolicy::AuthorOnly,
                )
                .await,
            Err(FsError::PermissionDenied)
        );

        let ns = Namespace::new();
        ns.bind(FsPath::parse("/space").unwrap(), mem, true, "space")
            .unwrap();
        ns.mkdir_with_policy(
            &FsPath::parse("/space/author").unwrap(),
            FsWritePolicy::AuthorOnly,
        )
        .await
        .unwrap();
        assert_eq!(
            ns.stat(&FsPath::parse("/space/author").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(FsWritePolicy::AuthorOnly)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn subtree_backend_forbids_root_mutations_and_parent_directory_squatting() {
        use crate::{FsLogFlags, FsWritePolicy};

        let mem = Arc::new(MemoryBackend::new());
        mem.mkdir(&FsPath::parse("/apps").unwrap()).await.unwrap();
        mem.mkdir(&FsPath::parse("/apps/jailed").unwrap())
            .await
            .unwrap();
        mem.write(&FsPath::parse("/apps/jailed/keep.txt").unwrap(), b"safe")
            .await
            .unwrap();

        let sub = SubtreeBackend::new(mem.clone(), FsPath::parse("/apps/jailed").unwrap());
        let root = FsPath::root();
        let child = FsPath::parse("/child.txt").unwrap();

        assert_eq!(
            sub.write(&root, b"pwn").await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            sub.write_with_policy(&root, b"pwn", FsWritePolicy::DomainEditors)
                .await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            sub.write_cas(&root, b"pwn", None).await,
            Err(FsError::PermissionDenied)
        );
        assert!(matches!(
            sub.begin_write_stream(&root, None).await,
            Err(FsError::PermissionDenied)
        ));
        assert_eq!(
            sub.merge_write(&root, &[], b"pwn").await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(sub.mkdir(&root).await, Err(FsError::PermissionDenied));
        assert_eq!(
            sub.mkdir_with_policy(&root, FsWritePolicy::DomainEditors)
                .await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            sub.create_log(&root, FsLogFlags::default()).await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            sub.create_log_with_policy(&root, FsLogFlags::default(), FsWritePolicy::DomainEditors)
                .await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(sub.remove(&root).await, Err(FsError::PermissionDenied));
        assert_eq!(
            sub.rename(&root, &child).await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            sub.rename(&child, &root).await,
            Err(FsError::PermissionDenied)
        );

        // Even if the mount root does not yet exist in the parent directory, a subpath-jailed
        // backend must never create or squat its own mount root entry in the parent directory.
        let uncreated = SubtreeBackend::new(mem.clone(), FsPath::parse("/apps/uncreated").unwrap());
        assert_eq!(
            uncreated.write(&root, b"squat").await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(uncreated.mkdir(&root).await, Err(FsError::PermissionDenied));
        assert_eq!(
            uncreated.create_log(&root, FsLogFlags::default()).await,
            Err(FsError::PermissionDenied)
        );
        assert_eq!(
            mem.stat(&FsPath::parse("/apps/uncreated").unwrap()).await,
            Err(FsError::NotFound)
        );

        // Descendant mutations inside the subtree still succeed cleanly.
        sub.write(&child, b"ok").await.unwrap();
        assert_eq!(
            mem.read(&FsPath::parse("/apps/jailed/child.txt").unwrap())
                .await
                .unwrap(),
            b"ok"
        );
        assert_eq!(
            mem.read(&FsPath::parse("/apps/jailed/keep.txt").unwrap())
                .await
                .unwrap(),
            b"safe"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::is_strict_subtree_mutation_target;

    #[kani::proof]
    #[kani::unwind(6)]
    fn subtree_mutation_gate_never_targets_mount_root() {
        let rel_buf: [u8; 4] = kani::any();
        let rel_len: usize = kani::any();
        kani::assume(rel_len >= 1 && rel_len <= rel_buf.len());
        kani::assume(rel_buf[0] == b'/');
        if rel_len > 1 {
            kani::assume(rel_buf[rel_len - 1] != b'/');
            kani::assume(rel_buf[1] != b'/');
        }
        let rel = &rel_buf[..rel_len];

        let allowed = is_strict_subtree_mutation_target(rel);
        if rel == b"/" {
            assert!(!allowed);
        } else {
            assert!(allowed);
            // Any allowed canonical relative path starts with '/' and has at least one segment
            // byte after '/', so joining onto any canonical mount root strictly extends the path.
            assert!(rel.len() >= 2);
            assert_eq!(rel[0], b'/');
            assert_ne!(rel[1], b'/');
        }
    }
}
