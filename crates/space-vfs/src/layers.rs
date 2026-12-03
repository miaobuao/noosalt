use std::sync::Arc;

use crate::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsFileTip, VfsFileVersion, VfsLogEvent,
    VfsLogFlags, VfsLogMutationOp, VfsLogReadDirection, VfsLogReadPage, VfsNodeKind, VfsPath,
    VfsReadChunk, VfsSegment, VfsStat, VfsWritePolicy, VfsWriteStream,
};

/// Enforces strict read-only semantics on any underlying backend.
pub struct ReadOnlyBackend {
    inner: Arc<dyn VfsBackend>,
}

impl ReadOnlyBackend {
    pub fn new(inner: Arc<dyn VfsBackend>) -> Self {
        Self { inner }
    }
}

impl VfsBackend for ReadOnlyBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            let mut st = self.inner.stat(path).await?;
            st.readonly = true;
            Ok(st)
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            let mut items = self.inner.readdir(path).await?;
            for item in &mut items {
                item.readonly = true;
            }
            Ok(items)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        self.inner.read(path)
    }

    fn write<'a>(
        &'a self,
        _path: &'a VfsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn mkdir<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn remove<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a VfsPath,
        _to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        self.inner.read_range(path, offset, len)
    }

    fn begin_write_stream<'a>(
        &'a self,
        _path: &'a VfsPath,
        _expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn VfsWriteStream>>, VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn write_cas<'a>(
        &'a self,
        _path: &'a VfsPath,
        _data: &'a [u8],
        _expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        _path: &'a VfsPath,
        _policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn write_with_policy<'a>(
        &'a self,
        _path: &'a VfsPath,
        _data: &'a [u8],
        _policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        self.inner.file_history(path)
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        self.inner.read_tips(path)
    }

    fn read_version<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        self.inner.read_version(path, version_hex)
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        self.inner
            .read_version_range(path, version_hex, offset, len)
    }

    fn merge_write<'a>(
        &'a self,
        _path: &'a VfsPath,
        _parent_version_hexes: &'a [String],
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn create_log<'a>(
        &'a self,
        _path: &'a VfsPath,
        _flags: VfsLogFlags,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn append_log<'a>(
        &'a self,
        _path: &'a VfsPath,
        _body: &'a [u8],
    ) -> ScopedFuture<'a, Result<VfsLogEvent, VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn mutate_log<'a>(
        &'a self,
        _path: &'a VfsPath,
        _owner_hex: &'a str,
        _nonce_hex: &'a str,
        _parent_record_hexes: &'a [String],
        _op: VfsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a VfsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: VfsLogReadDirection,
    ) -> ScopedFuture<'a, Result<VfsLogReadPage, VfsError>> {
        self.inner.read_log(path, cursor, limit, direction)
    }
}

/// Jails all operations beneath a fixed root prefix in the wrapped backend.
/// Because relative paths undergo `VfsPath` validation before rebase, escaping
/// above `root` is structurally impossible.
pub struct SubtreeBackend {
    inner: Arc<dyn VfsBackend>,
    root: VfsPath,
}

impl SubtreeBackend {
    pub fn new(inner: Arc<dyn VfsBackend>, root: VfsPath) -> Self {
        Self { inner, root }
    }

    fn translate(&self, rel: &VfsPath) -> VfsPath {
        self.root.join_path(rel)
    }
}

impl VfsBackend for SubtreeBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            let mut st = self.inner.stat(&full).await?;
            st.path = path.clone();
            Ok(st)
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.readdir(&full).await
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read(&full).await
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.write(&full, data).await
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.mkdir(&full).await
        })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.remove(&full).await
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let full_from = self.translate(from);
            let full_to = self.translate(to);
            self.inner.rename(&full_from, &full_to).await
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_range(&full, offset, len).await
        })
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a VfsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn VfsWriteStream>>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner
                .begin_write_stream(&full, expected_version_hex)
                .await
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner
                .write_cas(&full, data, expected_version_hex)
                .await
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.mkdir_with_policy(&full, policy).await
        })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.write_with_policy(&full, data, policy).await
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.file_history(&full).await
        })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_tips(&full).await
        })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_version(&full, version_hex).await
        })
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner
                .read_version_range(&full, version_hex, offset, len)
                .await
        })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a VfsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner
                .merge_write(&full, parent_version_hexes, data)
                .await
        })
    }

    fn create_log<'a>(
        &'a self,
        path: &'a VfsPath,
        flags: VfsLogFlags,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.create_log(&full, flags).await
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a VfsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<VfsLogEvent, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.append_log(&full, body).await
        })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a VfsPath,
        owner_hex: &'a str,
        nonce_hex: &'a str,
        parent_record_hexes: &'a [String],
        op: VfsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner
                .mutate_log(&full, owner_hex, nonce_hex, parent_record_hexes, op)
                .await
        })
    }

    fn read_log<'a>(
        &'a self,
        path: &'a VfsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: VfsLogReadDirection,
    ) -> ScopedFuture<'a, Result<VfsLogReadPage, VfsError>> {
        Box::pin(async move {
            let full = self.translate(path);
            self.inner.read_log(&full, cursor, limit, direction).await
        })
    }
}

/// Virtual 1-file capability directory bound to one explicit target file inside
/// an underlying backend. Mountable at `/open/<handle_id>` so a sandboxed
/// process can read/write `<file_name>` using ordinary path operations without
/// receiving directory traversal or sibling visibility in the host Space.
pub struct SingleFileBackend {
    inner: Arc<dyn VfsBackend>,
    target_path: VfsPath,
    file_name: VfsSegment,
    writable: bool,
}

impl SingleFileBackend {
    pub fn new(
        inner: Arc<dyn VfsBackend>,
        target_path: VfsPath,
        file_name: impl AsRef<str>,
        writable: bool,
    ) -> Result<Self, VfsError> {
        if target_path.is_root() {
            return Err(VfsError::InvalidPath);
        }
        let file_name = VfsSegment::parse(file_name.as_ref())?;
        Ok(Self {
            inner,
            target_path,
            file_name,
            writable,
        })
    }

    fn matches_file(&self, rel: &VfsPath) -> bool {
        !rel.is_root()
            && rel.segments().count() == 1
            && rel.segments().next() == Some(self.file_name.as_str())
    }
}

impl VfsBackend for SingleFileBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Ok(VfsStat {
                    path: VfsPath::root(),
                    kind: VfsNodeKind::Directory,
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
                return Err(VfsError::NotFound);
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
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            if self.matches_file(path) {
                return Err(VfsError::NotADirectory);
            }
            if !path.is_root() {
                return Err(VfsError::NotFound);
            }
            let entry = match self.inner.stat(&self.target_path).await {
                Ok(st) => VfsDirEntry {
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
                Err(VfsError::MissingObject) => VfsDirEntry {
                    name: self.file_name.clone(),
                    kind: VfsNodeKind::File,
                    size: 0,
                    readonly: !self.writable,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
                Err(VfsError::NotFound) if self.writable => {
                    return Ok(Vec::new());
                }
                Err(e) => return Err(e),
            };
            Ok(vec![entry])
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::NotFound);
            }
            self.inner.read(&self.target_path).await
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::PermissionDenied);
            }
            self.inner.write(&self.target_path, data).await
        })
    }

    fn mkdir<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn remove<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a VfsPath,
        _to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::NotFound);
            }
            self.inner.read_range(&self.target_path, offset, len).await
        })
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a VfsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn VfsWriteStream>>, VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::PermissionDenied);
            }
            self.inner
                .begin_write_stream(&self.target_path, expected_version_hex)
                .await
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::PermissionDenied);
            }
            self.inner
                .write_cas(&self.target_path, data, expected_version_hex)
                .await
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        _path: &'a VfsPath,
        _policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::PermissionDenied);
            }
            self.inner
                .write_with_policy(&self.target_path, data, policy)
                .await
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::NotFound);
            }
            self.inner.file_history(&self.target_path).await
        })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::NotFound);
            }
            self.inner.read_tips(&self.target_path).await
        })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::NotFound);
            }
            self.inner
                .read_version(&self.target_path, version_hex)
                .await
        })
    }

    fn read_version_range<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::NotFound);
            }
            self.inner
                .read_version_range(&self.target_path, version_hex, offset, len)
                .await
        })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a VfsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::PermissionDenied);
            }
            self.inner
                .merge_write(&self.target_path, parent_version_hexes, data)
                .await
        })
    }

    fn append_log<'a>(
        &'a self,
        path: &'a VfsPath,
        body: &'a [u8],
    ) -> ScopedFuture<'a, Result<VfsLogEvent, VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::PermissionDenied);
            }
            self.inner.append_log(&self.target_path, body).await
        })
    }

    fn mutate_log<'a>(
        &'a self,
        path: &'a VfsPath,
        owner_hex: &'a str,
        nonce_hex: &'a str,
        parent_record_hexes: &'a [String],
        op: VfsLogMutationOp,
    ) -> ScopedFuture<'a, Result<String, VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::PermissionDenied);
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
        path: &'a VfsPath,
        cursor: Option<&'a str>,
        limit: u32,
        direction: VfsLogReadDirection,
    ) -> ScopedFuture<'a, Result<VfsLogReadPage, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            if !self.matches_file(path) {
                return Err(VfsError::NotFound);
            }
            self.inner
                .read_log(&self.target_path, cursor, limit, direction)
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{MemoryBackend, StaticTreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath};

    use super::{SingleFileBackend, SubtreeBackend};

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn single_file_backend_isolates_siblings_and_enforces_writability() {
        let mem = Arc::new(MemoryBackend::new());
        mem.mkdir(&VfsPath::parse("/docs").unwrap()).await.unwrap();
        mem.write(&VfsPath::parse("/docs/target.txt").unwrap(), b"hello")
            .await
            .unwrap();
        mem.write(&VfsPath::parse("/docs/secret.txt").unwrap(), b"top-secret")
            .await
            .unwrap();

        let ro = SingleFileBackend::new(
            mem.clone(),
            VfsPath::parse("/docs/target.txt").unwrap(),
            "target.txt",
            false,
        )
        .unwrap();
        assert_eq!(
            SingleFileBackend::new(mem.clone(), VfsPath::root(), "target.txt", false).err(),
            Some(VfsError::InvalidPath)
        );
        assert_eq!(
            SingleFileBackend::new(
                mem.clone(),
                VfsPath::parse("/docs/target.txt").unwrap(),
                "../escape",
                false,
            )
            .err(),
            Some(VfsError::InvalidPath)
        );
        let root_items = ro.readdir(&VfsPath::root()).await.unwrap();
        assert_eq!(root_items.len(), 1);
        assert_eq!(root_items[0].name, "target.txt");
        assert!(root_items[0].readonly);
        assert_eq!(
            ro.read(&VfsPath::parse("/target.txt").unwrap())
                .await
                .unwrap(),
            b"hello"
        );
        assert_eq!(
            ro.read(&VfsPath::parse("/secret.txt").unwrap()).await,
            Err(VfsError::NotFound)
        );
        assert_eq!(
            ro.write(&VfsPath::parse("/target.txt").unwrap(), b"x")
                .await,
            Err(VfsError::ReadOnly)
        );

        let rw = SingleFileBackend::new(
            mem.clone(),
            VfsPath::parse("/docs/target.txt").unwrap(),
            "target.txt",
            true,
        )
        .unwrap();
        rw.write(&VfsPath::parse("/target.txt").unwrap(), b"updated")
            .await
            .unwrap();
        assert_eq!(
            mem.read(&VfsPath::parse("/docs/target.txt").unwrap())
                .await
                .unwrap(),
            b"updated"
        );
        assert_eq!(
            rw.write(&VfsPath::parse("/other.txt").unwrap(), b"nope")
                .await,
            Err(VfsError::PermissionDenied)
        );
        assert_eq!(
            rw.remove(&VfsPath::parse("/target.txt").unwrap()).await,
            Err(VfsError::PermissionDenied)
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
            .readdir(&VfsPath::parse("/apps").unwrap())
            .await
            .unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "demo");
        assert_eq!(apps[0].kind, VfsNodeKind::Directory);
        let sub = SubtreeBackend::new(tree, VfsPath::parse("/apps/demo").unwrap());
        assert_eq!(
            sub.read(&VfsPath::parse("/package.json").unwrap())
                .await
                .unwrap(),
            b"{}"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn memory_and_layer_backends_preserve_and_enforce_write_policies() {
        use crate::{Namespace, VfsWritePolicy};

        assert_eq!(
            serde_json::to_string(&VfsWritePolicy::ManagersOnly).unwrap(),
            "\"managers_only\""
        );
        assert_eq!(
            serde_json::from_str::<VfsWritePolicy>("\"author_only\"").unwrap(),
            VfsWritePolicy::AuthorOnly
        );
        assert_eq!(
            serde_json::from_str::<VfsWritePolicy>("\"domain_editors\"").unwrap(),
            VfsWritePolicy::DomainEditors
        );
        let group_bytes = [0xab; 32];
        let group_policy = VfsWritePolicy::Group(group_bytes);
        let wire = serde_json::to_string(&group_policy).unwrap();
        assert_eq!(wire, format!("\"group:{}\"", "ab".repeat(32)));
        assert_eq!(
            serde_json::from_str::<VfsWritePolicy>(&wire).unwrap(),
            group_policy
        );
        assert!(serde_json::from_str::<VfsWritePolicy>("\"group:short\"").is_err());
        assert!(serde_json::from_str::<VfsWritePolicy>("\"group:zzzz\"").is_err());

        let mem = Arc::new(MemoryBackend::new());
        assert_eq!(
            mem.stat(&VfsPath::root()).await.unwrap().write_policy,
            Some(VfsWritePolicy::DomainEditors)
        );

        mem.mkdir_with_policy(
            &VfsPath::parse("/apps").unwrap(),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .unwrap();
        mem.mkdir(&VfsPath::parse("/apps/custom").unwrap())
            .await
            .unwrap();
        mem.write(&VfsPath::parse("/apps/custom/index.html").unwrap(), b"v1")
            .await
            .unwrap();

        assert_eq!(
            mem.stat(&VfsPath::parse("/apps/custom/index.html").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(VfsWritePolicy::ManagersOnly)
        );
        assert_eq!(
            mem.write_with_policy(
                &VfsPath::parse("/apps/custom/index.html").unwrap(),
                b"v2",
                VfsWritePolicy::DomainEditors,
            )
            .await,
            Err(VfsError::PermissionDenied)
        );
        mem.write_with_policy(
            &VfsPath::parse("/apps/custom/index.html").unwrap(),
            b"v2",
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .unwrap();
        assert_eq!(
            mem.read(&VfsPath::parse("/apps/custom/index.html").unwrap())
                .await
                .unwrap(),
            b"v2"
        );

        mem.rename(
            &VfsPath::parse("/apps/custom").unwrap(),
            &VfsPath::parse("/apps/moved").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            mem.stat(&VfsPath::parse("/apps/moved/index.html").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(VfsWritePolicy::ManagersOnly)
        );

        let sub = SubtreeBackend::new(mem.clone(), VfsPath::parse("/apps").unwrap());
        sub.mkdir(&VfsPath::parse("/sub-inherited").unwrap())
            .await
            .unwrap();
        assert_eq!(
            sub.stat(&VfsPath::parse("/sub-inherited").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(VfsWritePolicy::ManagersOnly)
        );

        let single = SingleFileBackend::new(
            mem.clone(),
            VfsPath::parse("/apps/moved/index.html").unwrap(),
            "index.html",
            true,
        )
        .unwrap();
        assert_eq!(
            single
                .stat(&VfsPath::parse("/index.html").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(VfsWritePolicy::ManagersOnly)
        );
        assert_eq!(
            single
                .write_with_policy(
                    &VfsPath::parse("/index.html").unwrap(),
                    b"bad",
                    VfsWritePolicy::AuthorOnly,
                )
                .await,
            Err(VfsError::PermissionDenied)
        );

        let ns = Namespace::new();
        ns.bind(VfsPath::parse("/space").unwrap(), mem, true, "space")
            .unwrap();
        ns.mkdir_with_policy(
            &VfsPath::parse("/space/author").unwrap(),
            VfsWritePolicy::AuthorOnly,
        )
        .await
        .unwrap();
        assert_eq!(
            ns.stat(&VfsPath::parse("/space/author").unwrap())
                .await
                .unwrap()
                .write_policy,
            Some(VfsWritePolicy::AuthorOnly)
        );
    }
}
